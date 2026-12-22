/// Storage v2 — placement, erasure coding, client-key encryption and a client.
///
/// Parity with `sdk/ts/src/storage-v2/` and the node's `storage*` v2 RPCs
/// (`docs/storage-v2-proposal.md`). The pure helpers (`placementFor`, `shardId`,
/// `objectId`, `encodeShards`, `decodeShards`, `encodeObject`, `decodeObject`,
/// `deriveObjectKey`, `encryptObject`, `decryptObject`) are tested against the
/// same `zig/src/core/storage_v2_vectors.json` as the TypeScript SDK.
library;

import 'dart:convert';
import 'dart:math' as math;
import 'dart:typed_data';

import 'package:blake3_dart/blake3_dart.dart';
import 'package:cryptography/cryptography.dart' as cg;

import 'bytes.dart';
import 'client.dart';

// ── Placement ────────────────────────────────────────────────────────────────

/// Default replication factor for a whole object.
const int defaultK = 3;

const String _hrwDomain = 'sierpinski-hrw-v1';
const String _shardDomain = 'sierpinski-shard-v1';
const double _twoPow64 = 18446744073709551616.0;

/// A provider candidate for placement: node id and advertised capacity.
class PlacementNode {
  final int id;
  final int capacity;

  /// Pyramid set label for set-spread placement. Omitted/0 → the node is its
  /// own set (historical top-k behaviour).
  final int? set;

  const PlacementNode({required this.id, required this.capacity, this.set});

  factory PlacementNode.fromJson(Map<String, dynamic> m) => PlacementNode(
        id: _toInt(m['id']),
        capacity: _toInt(m['capacity']),
        set: m['set'] == null ? null : _toInt(m['set']),
      );
}

/// Weighted rendezvous (HRW) placement for [keyHex].
///
/// `h = u32_le(blake3(utf8("sierpinski-hrw-v1|" + keyHex + "|" + nodeId))[0..4]) * 2^32 + u32_le(bytes[4..8])`,
/// `u = (h + 0.5) / 2^64`, `w = capacity / totalCapacity`,
/// `score = round(w / -ln(u) * 1e9)`; top [k] by score descending, ties broken
/// by lower node id.
List<int> placementFor(String keyHex, List<PlacementNode> nodes, int k) {
  if (nodes.isEmpty || k <= 0) return const [];
  var totalCapacity = 0;
  for (final n in nodes) {
    totalCapacity += n.capacity;
  }
  if (totalCapacity <= 0) return const [];

  final scored = <({int id, int score, int set})>[];
  for (final node in nodes) {
    final preimage = utf8.encode('$_hrwDomain|$keyHex|${node.id}');
    final digest = blake3(Uint8List.fromList(preimage));
    final view = ByteData.sublistView(digest);
    final hi = view.getUint32(0, Endian.little);
    final lo = view.getUint32(4, Endian.little);
    // Compute in double: the u64 value (up to 2^64-1) overflows signed 64-bit
    // int in Dart. `hi * 2^32 + lo` is exact in a double (53 bits + 32 bits
    // still rounds, but the shared vectors are defined on the f64 formula).
    final h = hi.toDouble() * 4294967296.0 + lo.toDouble();
    final u = (h + 0.5) / _twoPow64;
    final w = node.capacity / totalCapacity;
    final score = (w / -math.log(u) * 1e9).round();
    final set = (node.set != null && node.set != 0) ? node.set! : node.id;
    scored.add((id: node.id, score: score, set: set));
  }
  scored.sort((a, b) {
    if (b.score != a.score) return b.score.compareTo(a.score);
    return a.id.compareTo(b.id);
  });

  // Set-spread: pass 1 takes one holder per distinct set (best score first);
  // pass 2 fills any remaining slots from the rest (distinct nodes) by score.
  // Unlabelled providers (set = own id) are each their own set → plain top-k.
  final want = k < scored.length ? k : scored.length;
  final chosen = <int>[];
  final usedSets = <int>{};
  for (final s in scored) {
    if (chosen.length >= want) break;
    if (usedSets.contains(s.set)) continue;
    usedSets.add(s.set);
    chosen.add(s.id);
  }
  if (chosen.length < want) {
    final chosenSet = chosen.toSet();
    for (final s in scored) {
      if (chosen.length >= want) break;
      if (chosenSet.contains(s.id)) continue;
      chosenSet.add(s.id);
      chosen.add(s.id);
    }
  }
  return chosen;
}

/// Shard id for shard [index] of [objectIdHex].
String shardId(String objectIdHex, int index) {
  final preimage = utf8.encode('$_shardDomain|$objectIdHex|$index');
  return toHex(blake3(Uint8List.fromList(preimage)));
}

/// Content-addressed object id: lowercase hex of `blake3(bytes)`.
String objectId(List<int> bytes) => toHex(blake3(Uint8List.fromList(bytes)));

// ── GF(256) + Reed–Solomon ───────────────────────────────────────────────────

/// GF(256) irreducible polynomial x^8 + x^4 + x^3 + x^2 + 1.
const int _gfPoly = 0x11d;

/// Multiply two GF(256) elements modulo [_gfPoly].
int gfMul(int a, int b) {
  var result = 0;
  var x = a & 0xff;
  var y = b & 0xff;
  while (y > 0) {
    if (y & 1 != 0) result ^= x;
    y >>= 1;
    x <<= 1;
    if (x & 0x100 != 0) x ^= _gfPoly;
  }
  return result & 0xff;
}

/// `x^exp` in GF(256) via repeated squaring.
int xpow(int x, int exp) {
  var result = 1;
  var base = x & 0xff;
  var e = exp;
  while (e > 0) {
    if (e & 1 != 0) result = gfMul(result, base);
    base = gfMul(base, base);
    e >>= 1;
  }
  return result;
}

/// Multiplicative inverse in GF(256) (`a^254`), 0 for 0.
int gfInv(int a) => (a & 0xff) == 0 ? 0 : xpow(a, 254);

List<int> _generatorRow(int r, int k) {
  if (r < k) {
    final row = List<int>.filled(k, 0);
    row[r] = 1;
    return row;
  }
  // Vandermonde parity row with x_r = r.
  return List<int>.generate(k, (c) => xpow(r, c));
}

void _xorInto(Uint8List dst, List<int> src, int coefficient) {
  if (coefficient == 0) return;
  if (coefficient == 1) {
    for (var i = 0; i < dst.length; i++) {
      dst[i] ^= src[i];
    }
    return;
  }
  for (var i = 0; i < dst.length; i++) {
    dst[i] ^= gfMul(coefficient, src[i]);
  }
}

/// Encode [k] equal-length data shards into `n = k + p` shards (data first).
List<Uint8List> encodeShards(List<Uint8List> data, int k, int p) {
  if (k < 1) throw RangeError('k must be >= 1');
  if (p < 0) throw RangeError('p must be >= 0');
  if (data.length != k) {
    throw RangeError('expected $k data shards, got ${data.length}');
  }
  final shardLen = data.first.length;
  for (final d in data) {
    if (d.length != shardLen) {
      throw RangeError('all data shards must have equal length');
    }
  }
  final out = <Uint8List>[];
  for (final d in data) {
    out.add(Uint8List.fromList(d));
  }
  for (var r = 0; r < p; r++) {
    final parity = Uint8List(shardLen);
    final row = _generatorRow(k + r, k);
    for (var c = 0; c < k; c++) {
      _xorInto(parity, data[c], row[c]);
    }
    out.add(parity);
  }
  return out;
}

List<List<int>> _invertMatrix(List<List<int>> matrix) {
  final n = matrix.length;
  final a = <List<int>>[];
  for (var i = 0; i < n; i++) {
    a.add([
      ...matrix[i],
      for (var j = 0; j < n; j++) i == j ? 1 : 0,
    ]);
  }
  for (var col = 0; col < n; col++) {
    var pivot = col;
    while (pivot < n && a[pivot][col] == 0) {
      pivot++;
    }
    if (pivot == n) throw RangeError('erasure: singular shard matrix');
    if (pivot != col) {
      final tmp = a[col];
      a[col] = a[pivot];
      a[pivot] = tmp;
    }
    final inv = gfInv(a[col][col]);
    for (var j = 0; j < 2 * n; j++) {
      a[col][j] = gfMul(a[col][j], inv);
    }
    for (var r = 0; r < n; r++) {
      if (r == col) continue;
      final factor = a[r][col];
      if (factor == 0) continue;
      for (var j = 0; j < 2 * n; j++) {
        a[r][j] ^= gfMul(factor, a[col][j]);
      }
    }
  }
  return [for (final row in a) row.sublist(n)];
}

/// An erasure shard with its index in `0..n-1`.
class IndexedShard {
  final int index;
  final Uint8List data;

  const IndexedShard(this.index, this.data);
}

/// Reconstruct the [k] data shards from any [k] distinct shards in [shards].
List<Uint8List> decodeShards(List<IndexedShard> shards, int k) {
  if (k < 1) throw RangeError('k must be >= 1');
  final byIndex = <int, Uint8List>{};
  for (final s in shards) {
    byIndex.putIfAbsent(s.index, () => s.data);
  }
  if (byIndex.length < k) {
    throw RangeError(
        'erasure: need $k distinct shards to decode, got ${byIndex.length}');
  }
  final keys = byIndex.keys.toList()..sort();
  final chosen = keys.take(k).map((i) => byIndex[i]!).toList();
  final shardLen = chosen.first.length;
  for (final d in chosen) {
    if (d.length != shardLen) {
      throw RangeError('all shards must have equal length');
    }
  }
  final matrix = [for (final i in keys.take(k)) _generatorRow(i, k)];
  final inverse = _invertMatrix(matrix);
  final out = <Uint8List>[];
  for (var r = 0; r < k; r++) {
    final dst = Uint8List(shardLen);
    for (var c = 0; c < k; c++) {
      _xorInto(dst, chosen[c], inverse[r][c]);
    }
    out.add(dst);
  }
  return out;
}

/// Shard length for an object of [byteLength] split across [k] data shards.
int shardSizeFor(int byteLength, int k) {
  if (k < 1) throw RangeError('k must be >= 1');
  return math.max(1, (byteLength + k - 1) ~/ k);
}

/// The shards produced by [encodeObject].
class EncodedObject {
  final List<Uint8List> shards;
  final int shardLen;

  const EncodedObject({required this.shards, required this.shardLen});
}

/// Split [bytes] across [k] data shards and add [p] parity shards.
///
/// A 4-byte big-endian length prefix is stored at the start of the payload so
/// [decodeObject] can trim the zero padding. Shard length is
/// `max(4, ceil((len + 4) / k))` so every shard can carry the prefix start.
EncodedObject encodeObject(Uint8List bytes, int k, int p) {
  if (bytes.length > 0xffffffff) {
    throw RangeError('object too large for a 4-byte length prefix');
  }
  final prefixed = Uint8List(4 + bytes.length);
  ByteData.sublistView(prefixed).setUint32(0, bytes.length, Endian.big);
  prefixed.setRange(4, prefixed.length, bytes);

  final shardLen = math.max(4, shardSizeFor(prefixed.length, k));
  final data = <Uint8List>[];
  for (var i = 0; i < k; i++) {
    final shard = Uint8List(shardLen);
    final start = i * shardLen;
    if (start < prefixed.length) {
      final end = math.min(start + shardLen, prefixed.length);
      shard.setRange(0, end - start, prefixed, start);
    }
    data.add(shard);
  }
  final shards = encodeShards(data, k, p);
  return EncodedObject(shards: shards, shardLen: shardLen);
}

/// Reconstruct and trim an object produced by [encodeObject].
Uint8List decodeObject(List<IndexedShard> shards, int k) {
  final data = decodeShards(shards, k);
  final shardLen = data.first.length;
  if (shardLen < 4) {
    throw RangeError('erasure: shard too small for length prefix');
  }
  final prefixed = Uint8List(shardLen * k);
  for (var i = 0; i < k; i++) {
    prefixed.setRange(i * shardLen, (i + 1) * shardLen, data[i]);
  }
  final declared = ByteData.sublistView(prefixed).getUint32(0, Endian.big);
  if (declared > prefixed.length - 4) {
    throw RangeError(
        'erasure: length prefix $declared exceeds payload ${prefixed.length - 4}');
  }
  return Uint8List.sublistView(prefixed, 4, 4 + declared);
}

// ── Client-key encryption ────────────────────────────────────────────────────

/// Format version byte.
const int objectEnvelopeVersion = 1;

/// HKDF info string for per-object key derivation.
const String objectKeyInfo = 'sierpinski.obj.v1';

const int _saltBytes = 16;
const int _ivBytes = 12;
const int _tagBytes = 16;
const int _keyBytes = 32;

/// Header size ahead of the sealed body: version + salt + iv.
const int objectEnvelopeHeaderBytes = 1 + _saltBytes + _ivBytes;

final cg.AesGcm _aes = cg.AesGcm.with256bits();
final cg.Hkdf _hkdf = cg.Hkdf(hmac: cg.Hmac.sha256(), outputLength: _keyBytes);

final math.Random _rng = math.Random.secure();

Uint8List _randomBytes(int length) {
  final out = Uint8List(length);
  for (var i = 0; i < length; i++) {
    out[i] = _rng.nextInt(256);
  }
  return out;
}

/// Derive the 32-byte AES-256-GCM object key from [masterKey] and [salt]
/// (HKDF-SHA256, info `"sierpinski.obj.v1"`).
Future<Uint8List> deriveObjectKey(Uint8List masterKey, Uint8List salt) async {
  final key = await _hkdf.deriveKey(
    secretKey: cg.SecretKey(masterKey),
    nonce: salt,
    info: utf8.encode(objectKeyInfo),
  );
  return Uint8List.fromList(await key.extractBytes());
}

/// Seal [plaintext] under [masterKey]: `version ‖ salt(16) ‖ iv(12) ‖ sealed ‖ tag(16)`.
class EncryptedObject {
  final Uint8List ciphertext;
  final Uint8List salt;

  const EncryptedObject({required this.ciphertext, required this.salt});
}

Future<EncryptedObject> encryptObject(
    Uint8List plaintext, Uint8List masterKey) async {
  final salt = _randomBytes(_saltBytes);
  final iv = _randomBytes(_ivBytes);
  final keyBytes = await deriveObjectKey(masterKey, salt);
  final box = await _aes.encrypt(
    plaintext,
    secretKey: cg.SecretKey(keyBytes),
    nonce: iv,
  );
  final sealed = concatBytes([box.cipherText, box.mac.bytes]);
  final ciphertext = Uint8List(objectEnvelopeHeaderBytes + sealed.length);
  ciphertext[0] = objectEnvelopeVersion;
  ciphertext.setRange(1, 1 + _saltBytes, salt);
  ciphertext.setRange(1 + _saltBytes, objectEnvelopeHeaderBytes, iv);
  ciphertext.setRange(objectEnvelopeHeaderBytes, ciphertext.length, sealed);
  return EncryptedObject(ciphertext: ciphertext, salt: salt);
}

/// Whether [bytes] starts with a well-formed header (version + salt + iv).
bool looksLikeObjectEnvelope(Uint8List bytes) =>
    bytes.length >= objectEnvelopeHeaderBytes + _tagBytes &&
    bytes[0] == objectEnvelopeVersion;

/// Open an object sealed by [encryptObject]. Throws if the header is malformed,
/// the key is wrong, or the tag does not verify.
Future<Uint8List> decryptObject(
    Uint8List ciphertext, Uint8List masterKey) async {
  if (ciphertext.length < objectEnvelopeHeaderBytes + _tagBytes) {
    throw ArgumentError('storage-v2: not a client-key object envelope');
  }
  if (ciphertext[0] != objectEnvelopeVersion) {
    throw ArgumentError(
        'storage-v2: unsupported object envelope version ${ciphertext[0]}');
  }
  final salt = Uint8List.sublistView(ciphertext, 1, 1 + _saltBytes);
  final iv = Uint8List.sublistView(
      ciphertext, 1 + _saltBytes, objectEnvelopeHeaderBytes);
  final sealed = Uint8List.sublistView(ciphertext, objectEnvelopeHeaderBytes);
  final body = sealed.sublist(0, sealed.length - _tagBytes);
  final mac = sealed.sublist(sealed.length - _tagBytes);
  final keyBytes = await deriveObjectKey(masterKey, salt);
  final clear = await _aes.decrypt(
    cg.SecretBox(body, nonce: iv, mac: cg.Mac(mac)),
    secretKey: cg.SecretKey(keyBytes),
  );
  return Uint8List.fromList(clear);
}

// ── Client ───────────────────────────────────────────────────────────────────

/// Threshold at or below which an object is stored whole (replicated).
const int wholeObjectMaxBytes = 1024 * 1024;

/// Erasure defaults for large objects (any 8 of 11 reconstruct).
const int defaultErasureK = 8;
const int defaultErasureP = 3;

/// Typed storage-v2 errors.
enum StorageV2ErrorCode {
  notFound,
  unavailable,
  quotaExceeded,
  integrityFailed,
  authRequired,
  rpcError,
  badRequest,
}

class StorageV2Error implements Exception {
  final StorageV2ErrorCode code;
  final String message;
  final Object? cause;

  const StorageV2Error(this.code, this.message, [this.cause]);

  @override
  String toString() => 'StorageV2Error(${code.name}): $message';
}

/// Map a thrown RPC/transport error to a typed [StorageV2Error] (heuristic).
StorageV2Error mapStorageError(Object error) {
  if (error is StorageV2Error) return error;
  final message = error.toString();
  final lc = message.toLowerCase();
  StorageV2Error make(StorageV2ErrorCode code) =>
      StorageV2Error(code, message, error);
  if (RegExp(r'not[ _-]?found').hasMatch(lc)) {
    return make(StorageV2ErrorCode.notFound);
  }
  if (RegExp(r'quota|limit|too large|insufficient storage|payload too')
      .hasMatch(lc)) {
    return make(StorageV2ErrorCode.quotaExceeded);
  }
  if (RegExp(r'auth|session|caller|unauthori[sz]ed|forbidden|permission')
      .hasMatch(lc)) {
    return make(StorageV2ErrorCode.authRequired);
  }
  if (RegExp(r'hash|integrity|corrupt|mismatch|checksum|digest').hasMatch(lc)) {
    return make(StorageV2ErrorCode.integrityFailed);
  }
  if (RegExp(r'bad request|invalid|malformed|missing (?:field|param)')
      .hasMatch(lc)) {
    return make(StorageV2ErrorCode.badRequest);
  }
  if (error is RpcHttpError) {
    if (error.status == 401 || error.status == 403) {
      return make(StorageV2ErrorCode.authRequired);
    }
    if (error.status == 404) return make(StorageV2ErrorCode.notFound);
    if (error.status == 503 || error.status == 429) {
      return make(StorageV2ErrorCode.unavailable);
    }
    return make(StorageV2ErrorCode.rpcError);
  }
  if (error is RpcNetworkError) {
    return make(StorageV2ErrorCode.unavailable);
  }
  return make(StorageV2ErrorCode.rpcError);
}

/// Parse `holders` from `{ "<index>": [nodeIds] }` or `[[nodeIds], ...]`
/// into `{ index: [nodeIds] }`.
Map<int, List<int>> parseHolders(Object? raw) {
  final out = <int, List<int>>{};
  if (raw is List) {
    for (var i = 0; i < raw.length; i++) {
      final entry = raw[i];
      if (entry is List) {
        out[i] = entry.map(_toInt).toList();
      } else if (entry is Map) {
        final ids = entry['node_ids'] ?? entry['nodeIds'];
        if (ids is List) out[i] = ids.map(_toInt).toList();
      }
    }
    return out;
  }
  if (raw is Map) {
    for (final entry in raw.entries) {
      final index = int.tryParse('${entry.key}');
      if (index == null) continue;
      final value = entry.value;
      if (value is List) out[index] = value.map(_toInt).toList();
    }
  }
  return out;
}

int _toInt(Object? value, [int fallback = 0]) {
  if (value is int) return value;
  if (value is num) return value.toInt();
  if (value is String && value.isNotEmpty) {
    return int.tryParse(value) ?? fallback;
  }
  return fallback;
}

num _toNum(Object? value, [num fallback = 0]) {
  if (value is num) return value;
  if (value is String && value.isNotEmpty) {
    return num.tryParse(value) ?? fallback;
  }
  return fallback;
}

String _toBase64(Uint8List bytes) => base64Encode(bytes);

Uint8List _fromBase64(String b64) =>
    b64.isEmpty ? Uint8List(0) : Uint8List.fromList(base64Decode(b64));

/// Options for [StorageV2Client.put].
class StorageV2PutOptions {
  /// `"public"` (default) stores plain bytes; `"client-key"` seals first.
  final String mode;

  /// Master key for `client-key` mode (required there).
  final Uint8List? key;

  /// Data-shard count override (erasure split only).
  final int? k;

  /// Parity-shard count override (erasure split only).
  final int? p;

  /// Keep replicating past the default epoch TTL.
  final bool? pin;

  final String? name;
  final String? mime;

  const StorageV2PutOptions({
    this.mode = 'public',
    this.key,
    this.k,
    this.p,
    this.pin,
    this.name,
    this.mime,
  });
}

/// Result of [StorageV2Client.put].
class StorageRef {
  final String id;
  final int size;
  final int k;
  final int p;
  final int n;
  final Map<int, List<int>> holders;
  final bool pinned;
  final String mode;
  final int originalSize;

  const StorageRef({
    required this.id,
    required this.size,
    required this.k,
    required this.p,
    required this.n,
    required this.holders,
    required this.pinned,
    required this.mode,
    required this.originalSize,
  });
}

/// Result of [StorageV2Client.head].
class StorageV2Head {
  final String id;
  final int size;
  final int k;
  final int p;
  final int n;
  final Map<int, List<int>> holders;
  final bool pinned;
  final String status;
  final int createdEpoch;

  const StorageV2Head({
    required this.id,
    required this.size,
    required this.k,
    required this.p,
    required this.n,
    required this.holders,
    required this.pinned,
    required this.status,
    required this.createdEpoch,
  });
}

/// Result of [StorageV2Client.quota].
class StorageV2Quota {
  final int usedBytes;
  final int limitBytes;
  final int objects;
  final int limitObjects;

  const StorageV2Quota({
    required this.usedBytes,
    required this.limitBytes,
    required this.objects,
    required this.limitObjects,
  });
}

/// One entry of [StorageV2Client.providers].
class StorageV2Provider {
  final int nodeId;
  final num capacityBytes;
  final num usedBytes;
  final num weight;
  final String status;

  const StorageV2Provider({
    required this.nodeId,
    required this.capacityBytes,
    required this.usedBytes,
    required this.weight,
    required this.status,
  });

  PlacementNode get placementNode =>
      PlacementNode(id: nodeId, capacity: capacityBytes.toInt());
}

/// Storage v2 client — high-level encrypted object store over the node's
/// `storagePut` / `storageGet` / `storageStat` / `storageDelete` /
/// `storageQuota` / `storageProviders` RPCs.
class StorageV2Client {
  final SierpinskiClient _sdk;

  StorageV2Client(SierpinskiClientConfig config, {SierpinskiClient? client})
      : _sdk = client ?? SierpinskiClient(config);

  StorageV2Client.fromClient(this._sdk);

  SierpinskiClient get client => _sdk;

  /// Store [bytes]. `public` ids are `blake3(bytes)`; `client-key` seals first
  /// (requires `key`) and ids are the blake3 of the ciphertext. Objects up to
  /// 1 MiB are stored whole (`k=1, p=0`); larger ones are erasure-coded
  /// (`k=8, p=3`, degraded to the active provider count on small clusters).
  Future<StorageRef> put(Uint8List bytes,
      [StorageV2PutOptions opts = const StorageV2PutOptions()]) async {
    final Uint8List stored;
    if (opts.mode == 'client-key') {
      if (opts.key == null) {
        throw const StorageV2Error(
            StorageV2ErrorCode.badRequest, 'client-key mode requires key');
      }
      if (opts.key!.isEmpty) {
        throw const StorageV2Error(
            StorageV2ErrorCode.badRequest, 'key must not be empty');
      }
      stored = (await encryptObject(bytes, opts.key!)).ciphertext;
    } else if (opts.mode == 'public') {
      stored = bytes;
    } else {
      throw StorageV2Error(
          StorageV2ErrorCode.badRequest, 'unknown storage mode: ${opts.mode}');
    }

    final id = objectId(stored);
    final useErasure = stored.length > wholeObjectMaxBytes;
    var k = useErasure ? (opts.k ?? defaultErasureK) : 1;
    var p = useErasure ? (opts.p ?? defaultErasureP) : 0;
    if (useErasure) {
      if (k < 1) {
        throw const StorageV2Error(
            StorageV2ErrorCode.badRequest, 'k must be >= 1');
      }
      if (p < 0) {
        throw const StorageV2Error(
            StorageV2ErrorCode.badRequest, 'p must be >= 0');
      }
      try {
        final providers = await this.providers();
        if (providers.isNotEmpty && k + p > providers.length) {
          k = math.max(1, providers.length - 1);
          p = 1;
        }
      } catch (_) {
        // Fall through and let storagePut accept or reject the requested k/p.
      }
    }

    final List<Uint8List> shardBytes =
        useErasure ? encodeObject(stored, k, p).shards : [stored];
    final wireShards = <Map<String, Object?>>[
      for (var i = 0; i < shardBytes.length; i++)
        {'index': i, 'data_b64': _toBase64(shardBytes[i])},
    ];

    final Map<String, Object?> params = {
      'id': id,
      'shards': wireShards,
      'k': k,
      'p': p,
      if (opts.pin != null) 'pin': opts.pin,
      if (opts.name != null) 'name': opts.name,
      if (opts.mime != null) 'mime': opts.mime,
    };

    final Map<String, dynamic> raw;
    try {
      raw = _map(await _sdk.rpc<Object?>('storagePut', params));
    } catch (error) {
      throw mapStorageError(error);
    }
    final resultK = _toInt(raw['k'], k);
    final resultP = _toInt(raw['p'], p);
    return StorageRef(
      id: raw['id'] is String && (raw['id'] as String).isNotEmpty
          ? raw['id'] as String
          : id,
      size: _toInt(raw['bytes'], stored.length),
      k: resultK,
      p: resultP,
      n: _toInt(raw['n'], resultK + resultP),
      holders: parseHolders(raw['holders']),
      pinned: raw['pinned'] == true || opts.pin == true,
      mode: opts.mode,
      originalSize: bytes.length,
    );
  }

  /// Fetch the whole object [id], verify `blake3(bytes) == id`, and decrypt
  /// when [key] is given and the bytes carry a client-key envelope.
  Future<Uint8List> get(String id, {Uint8List? key}) async {
    final Map<String, dynamic> raw;
    try {
      raw = _map(await _sdk.rpc<Object?>('storageGet', {'id': id}));
    } catch (error) {
      throw mapStorageError(error);
    }
    final payload = _fromBase64('${raw['payload_base64'] ?? ''}');
    final actualId = objectId(payload);
    if (actualId != id) {
      throw StorageV2Error(StorageV2ErrorCode.integrityFailed,
          'object id mismatch: expected $id, got $actualId');
    }
    if (key != null && looksLikeObjectEnvelope(payload)) {
      try {
        return await decryptObject(payload, key);
      } catch (error) {
        throw StorageV2Error(
            StorageV2ErrorCode.integrityFailed, '$error', error);
      }
    }
    return payload;
  }

  /// Fetch object metadata via `storageStat`.
  Future<StorageV2Head> head(String id) async {
    final Map<String, dynamic> raw;
    try {
      raw = _map(await _sdk.rpc<Object?>('storageStat', {'id': id}));
    } catch (error) {
      throw mapStorageError(error);
    }
    final k = _toInt(raw['k']);
    final p = _toInt(raw['p']);
    return StorageV2Head(
      id: raw['id'] is String && (raw['id'] as String).isNotEmpty
          ? raw['id'] as String
          : id,
      size: _toInt(raw['size']),
      k: k,
      p: p,
      n: _toInt(raw['n'], k + p),
      holders: parseHolders(raw['holders']),
      pinned: raw['pinned'] == true,
      status: '${raw['status'] ?? ''}',
      createdEpoch: _toInt(raw['created_epoch']),
    );
  }

  /// Delete an object (unpin + drop owner record) via `storageDelete`.
  Future<({String id, bool deleted})> delete(String id) async {
    final Map<String, dynamic> raw;
    try {
      raw = _map(await _sdk.rpc<Object?>('storageDelete', {'id': id}));
    } catch (error) {
      throw mapStorageError(error);
    }
    return (
      id: raw['id'] is String && (raw['id'] as String).isNotEmpty
          ? raw['id'] as String
          : id,
      deleted: raw['deleted'] == true || raw['accepted'] == true,
    );
  }

  /// Pin an object via `storagePin` (a pinned object is never GC-eligible).
  Future<({String id, bool pinned})> pin(String id) =>
      _setPin('storagePin', id);

  /// Unpin an object via `storageUnpin` (it becomes GC-eligible again).
  Future<({String id, bool pinned})> unpin(String id) =>
      _setPin('storageUnpin', id);

  Future<({String id, bool pinned})> _setPin(String method, String id) async {
    final Map<String, dynamic> raw;
    try {
      raw = _map(await _sdk.rpc<Object?>(method, {'id': id}));
    } catch (error) {
      throw mapStorageError(error);
    }
    return (
      id: raw['id'] is String && (raw['id'] as String).isNotEmpty
          ? raw['id'] as String
          : id,
      pinned: raw['pinned'] == true,
    );
  }

  /// Caller's quota via `storageQuota`.
  Future<StorageV2Quota> quota() async {
    final Map<String, dynamic> raw;
    try {
      raw = _map(await _sdk.rpc<Object?>('storageQuota', {}));
    } catch (error) {
      throw mapStorageError(error);
    }
    return StorageV2Quota(
      usedBytes: _toInt(raw['used_bytes']),
      limitBytes: _toInt(raw['limit_bytes']),
      objects: _toInt(raw['objects']),
      limitObjects: _toInt(raw['limit_objects']),
    );
  }

  /// Active storage provider set via `storageProviders`.
  Future<List<StorageV2Provider>> providers() async {
    final Map<String, dynamic> raw;
    try {
      raw = _map(await _sdk.rpc<Object?>('storageProviders', {}));
    } catch (error) {
      throw mapStorageError(error);
    }
    final list = raw['providers'];
    if (list is! List) return const [];
    return [
      for (final entry in list)
        if (entry is Map)
          StorageV2Provider(
            nodeId: _toInt(entry['node_id'] ?? entry['nodeId']),
            capacityBytes:
                _toNum(entry['capacity_bytes'] ?? entry['capacityBytes']),
            usedBytes: _toNum(entry['used_bytes'] ?? entry['usedBytes']),
            weight: _toNum(entry['weight'], 1),
            status: '${entry['status'] ?? ''}',
          ),
    ];
  }

  /// Client-side placement verification: expected holders for [id] (whole
  /// object, `k = defaultK`).
  List<int> placementFor(String id, List<StorageV2Provider> providers,
      [int k = defaultK]) {
    return placementForImpl(
        id, [for (final p in providers) p.placementNode], k);
  }

  /// Expected holders for shard [index] of [id] (`k = 1`).
  List<int> shardHolders(
      String id, int index, List<StorageV2Provider> providers) {
    return placementForImpl(
        shardId(id, index), [for (final p in providers) p.placementNode], 1);
  }
}

/// Unshadowed entry point for [StorageV2Client.placementFor].
List<int> placementForImpl(String keyHex, List<PlacementNode> nodes, int k) =>
    placementFor(keyHex, nodes, k);

Map<String, dynamic> _map(Object? raw) =>
    raw is Map ? Map<String, dynamic>.from(raw) : <String, dynamic>{};

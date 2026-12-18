/// Client-side confidential pool: leaf sync, Merkle paths, witness building and
/// proof submission. Mirrors `sdk/ts/src/confidential-wallet.ts`.
///
/// The chain only publishes commitments, so a wallet:
///   1. syncs leaves (`getPoolLeaves`),
///   2. finds its own notes (index + value/rcm/owner/memo from its note store),
///   3. rebuilds the tree locally and derives the two input paths,
///   4. builds the statement/witness, and
///   5. asks a prover (local `zk_prover`, or a delegated one) for a receipt.
///
/// The hashing and encoding here must match `services/zk-sidecar/risc0/types`
/// exactly: Keccak-256 with single-byte domain tags and little-endian scalars.
library;

import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:pointycastle/digests/keccak.dart';

import 'bytes.dart';
import 'client.dart';
import 'kem_wrap.dart';

const int depth = 32;
const int inputsCount = 2;
const int outputsCount = 2;

const int modeTransfer = 0;
const int modeUnshield = 1;
const int modeShield = 2;
const int modeProduct = 3;

const int _tagNote = 1;
const int _tagNode = 2;
const int _tagNullifier = 3;
const int _tagNkPub = 4;
const int _tagAddress = 5;
const int _tagMemo = 6;

final Uint8List _zero32 = Uint8List(32);

Uint8List _keccak256(List<int> data) {
  final bytes = data is Uint8List ? data : Uint8List.fromList(data);
  final digest = KeccakDigest(256)..update(bytes, 0, bytes.length);
  final out = Uint8List(digest.digestSize);
  digest.doFinal(out, 0);
  return out;
}

Uint8List _concat(List<List<int>> parts) => concatBytes(parts);

Uint8List _u64le(Object value) {
  final v = value is BigInt ? value : BigInt.from(value as num);
  final out = Uint8List(8);
  var x = v;
  for (var i = 0; i < 8; i++) {
    out[i] = (x & BigInt.from(0xff)).toInt();
    x >>= 8;
  }
  return out;
}

Uint8List _u16le(int value) {
  final out = Uint8List(2);
  out[0] = value & 0xff;
  out[1] = (value >> 8) & 0xff;
  return out;
}

Uint8List _tagged(int tag) => Uint8List.fromList([tag]);

BigInt _big(Object value) =>
    value is BigInt ? value : BigInt.from(value as num);

/// Commitment hash for a note: `keccak256(TAG|token|value|rcm|owner|memoHash)`.
Uint8List hashNote(
  Object tokenId,
  Object value,
  Uint8List rcm,
  Uint8List owner,
  Uint8List memoHash,
) =>
    _keccak256(_concat([
      _tagged(_tagNote),
      _u64le(tokenId),
      _u64le(value),
      rcm,
      owner,
      memoHash
    ]));

/// Internal Merkle node hash: `keccak256(TAG|left|right)`.
Uint8List hashNode(Uint8List left, Uint8List right) =>
    _keccak256(_concat([_tagged(_tagNode), left, right]));

/// Nullifier: `keccak256(TAG|nk|cm)`.
Uint8List hashNullifier(Uint8List nk, Uint8List cm) =>
    _keccak256(_concat([_tagged(_tagNullifier), nk, cm]));

/// Nullifier public key: `keccak256(TAG|nk)`.
Uint8List nullifierPublicKey(Uint8List nk) =>
    _keccak256(_concat([_tagged(_tagNkPub), nk]));

/// Shielded address: `keccak256(TAG|nk_pub)`.
Uint8List shieldedAddress(Uint8List nk) =>
    _keccak256(_concat([_tagged(_tagAddress), nullifierPublicKey(nk)]));

/// Memo hash: `keccak256(TAG|len|memo)`.
Uint8List memoHash(Uint8List memo) => memoHashOfBytes(memo);

/// 32 random bytes.
Uint8List randomBytes32() {
  final rng = Random.secure();
  final out = Uint8List(32);
  for (var i = 0; i < 32; i++) {
    out[i] = rng.nextInt(256);
  }
  return out;
}

// ── Merkle tree ──────────────────────────────────────────────────────────────

class MerklePath {
  final List<Uint8List> sibling;
  final List<int> bit;
  const MerklePath({required this.sibling, required this.bit});
}

/// Sparse tree over the published leaves.
class MerkleTree {
  final Uint8List root;
  final int _depth;
  final List<Map<int, Uint8List>> _levels;
  final List<Uint8List> _empty;

  MerkleTree._(this.root, this._depth, this._levels, this._empty);

  /// Sibling hashes and direction bits for [index].
  MerklePath path(int index) {
    final sibling = <Uint8List>[];
    final bit = <int>[];
    var idx = index;
    for (var l = 0; l < _depth; l++) {
      final isRight = idx & 1;
      sibling.add(_levels[l][idx ^ 1] ?? _empty[l]);
      bit.add(isRight);
      idx >>= 1;
    }
    return MerklePath(sibling: sibling, bit: bit);
  }
}

/// Sparse tree over the published leaves; missing siblings are empty subtrees.
MerkleTree buildTree(List<Uint8List> leaves, {int depth = 32}) {
  final empty = List<Uint8List>.generate(depth + 1, (_) => Uint8List(32));
  empty[0] = _zero32;
  for (var l = 1; l <= depth; l++) {
    empty[l] = hashNode(empty[l - 1], empty[l - 1]);
  }

  final levels =
      List<Map<int, Uint8List>>.generate(depth + 1, (_) => <int, Uint8List>{});
  for (var i = 0; i < leaves.length; i++) {
    levels[0][i] = leaves[i];
  }
  for (var l = 0; l < depth; l++) {
    final cur = levels[l];
    final next = <int, Uint8List>{};
    final parents = <int>{for (final k in cur.keys) k >> 1};
    for (final parent in parents) {
      final left = cur[parent * 2] ?? empty[l];
      final right = cur[parent * 2 + 1] ?? empty[l];
      next[parent] = hashNode(left, right);
    }
    levels[l + 1] = next;
  }

  final root = levels[depth][0] ?? empty[depth];
  return MerkleTree._(root, depth, levels, empty);
}

// ── Notes ────────────────────────────────────────────────────────────────────

/// A plaintext note in the local store.
class PlainNote {
  /// Leaf index in the pool.
  final int index;
  final BigInt value;
  final Uint8List rcm;

  /// Shielded address (32 bytes).
  final Uint8List owner;
  final Uint8List memoHash;

  /// Optional memo plaintext (≤128 bytes); when present `memoHash` is derived.
  final Uint8List? memo;

  const PlainNote({
    required this.index,
    required this.value,
    required this.rcm,
    required this.owner,
    required this.memoHash,
    this.memo,
  });
}

/// An output note to create.
class OutputNote {
  final BigInt value;
  final Uint8List rcm;
  final Uint8List owner;
  final Uint8List? memoHash;
  final Uint8List? memo;

  const OutputNote({
    required this.value,
    required this.rcm,
    required this.owner,
    this.memoHash,
    this.memo,
  });
}

/// Statement JSON sent to the prover.
class StatementJson {
  final int mode;
  final int tokenId;
  final List<int> anchor;
  final int fee;
  final int exitAmount;
  final Object exitRecipient; // int | BigInt (u64)
  final List<List<int>> nullifiers;
  final List<List<int>> commitments;

  const StatementJson({
    required this.mode,
    required this.tokenId,
    required this.anchor,
    required this.fee,
    required this.exitAmount,
    required this.exitRecipient,
    required this.nullifiers,
    required this.commitments,
  });

  StatementJson copyWith({
    int? mode,
    int? exitAmount,
    Object? exitRecipient,
  }) =>
      StatementJson(
        mode: mode ?? this.mode,
        tokenId: tokenId,
        anchor: anchor,
        fee: fee,
        exitAmount: exitAmount ?? this.exitAmount,
        exitRecipient: exitRecipient ?? this.exitRecipient,
        nullifiers: nullifiers,
        commitments: commitments,
      );

  Map<String, Object?> toJson() => {
        'mode': mode,
        'token_id': tokenId,
        'anchor': anchor,
        'fee': fee,
        'exit_amount': exitAmount,
        'exit_recipient': exitRecipient,
        'nullifiers': nullifiers,
        'commitments': commitments,
      };
}

/// Witness JSON sent to the prover.
class WitnessJson {
  final int tokenId;
  final int fee;
  final List<int> inValue;
  final List<List<int>> inRcm;
  final List<List<int>> inOwner;
  final List<List<int>> inMemoHash;
  final List<int> outValue;
  final List<List<int>> outRcm;
  final List<List<int>> outOwner;
  final List<List<int>> outMemoHash;
  final List<int> nk;
  final List<List<List<int>>> sibling;
  final List<List<int>> bit;

  const WitnessJson({
    required this.tokenId,
    required this.fee,
    required this.inValue,
    required this.inRcm,
    required this.inOwner,
    required this.inMemoHash,
    required this.outValue,
    required this.outRcm,
    required this.outOwner,
    required this.outMemoHash,
    required this.nk,
    required this.sibling,
    required this.bit,
  });

  Map<String, Object?> toJson() => {
        'token_id': tokenId,
        'fee': fee,
        'in_value': inValue,
        'in_rcm': inRcm,
        'in_owner': inOwner,
        'in_memo_hash': inMemoHash,
        'out_value': outValue,
        'out_rcm': outRcm,
        'out_owner': outOwner,
        'out_memo_hash': outMemoHash,
        'nk': nk,
        'sibling': sibling,
        'bit': bit,
      };
}

class ProofRequest {
  final StatementJson statement;
  final WitnessJson witness;
  const ProofRequest({required this.statement, required this.witness});
}

int _toNum(Object v) => v is BigInt ? v.toInt() : (v as num).toInt();

Uint8List _memoHashOf({Uint8List? memoHash, Uint8List? memo}) {
  if (memoHash != null) return memoHash;
  if (memo != null) return memoHashOfBytes(memo);
  throw ArgumentError('note has neither a memo nor a memoHash');
}

/// Same as [memoHash] but under a distinct name to avoid a field/function
/// clash inside this library.
Uint8List memoHashOfBytes(Uint8List memo) =>
    _keccak256(_concat([_tagged(_tagMemo), _u16le(memo.length), memo]));

Uint8List noteCommitment(int tokenId, OutputNote n) => hashNote(tokenId,
    n.value, n.rcm, n.owner, _memoHashOf(memoHash: n.memoHash, memo: n.memo));

Uint8List _plainNoteCommitment(int tokenId, PlainNote n) => hashNote(tokenId,
    n.value, n.rcm, n.owner, _memoHashOf(memoHash: n.memoHash, memo: n.memo));

List<int> _list(Uint8List b) => List<int>.from(b);

/// Build a 2-in/2-out witness from two known input notes and two outputs.
ProofRequest buildTransferWitness({
  required int tokenId,
  Object fee = 0,
  required Uint8List nk,
  required List<PlainNote> inputs,
  required List<OutputNote> outputs,
  required List<Uint8List> leaves,
  int? productId,
}) {
  final tree = buildTree(leaves);
  final address = shieldedAddress(nk);
  final pid = productId ?? 0;
  if (productId != null && pid == 0) {
    throw ArgumentError('productId must be non-zero');
  }

  for (final input in inputs) {
    final cm = _plainNoteCommitment(tokenId, input);
    final leaf = input.index < leaves.length ? leaves[input.index] : null;
    if (leaf == null || toHex(leaf) != toHex(cm)) {
      throw ArgumentError('input note does not match the leaf at its index');
    }
    if (toHex(input.owner) != toHex(address)) {
      throw ArgumentError('input note is not owned by this nullifier key');
    }
  }

  final paths = [for (final i in inputs) tree.path(i.index)];
  final nullifiers = [
    for (final i in inputs) hashNullifier(nk, _plainNoteCommitment(tokenId, i))
  ];

  final statement = StatementJson(
    mode: pid == 0 ? modeTransfer : modeProduct,
    tokenId: tokenId,
    anchor: _list(tree.root),
    fee: _toNum(fee),
    exitAmount: 0,
    exitRecipient: pid,
    nullifiers: [for (final n in nullifiers) _list(n)],
    commitments: [for (final o in outputs) _list(noteCommitment(tokenId, o))],
  );

  final witness = WitnessJson(
    tokenId: tokenId,
    fee: _toNum(fee),
    inValue: [for (final i in inputs) _toNum(i.value)],
    inRcm: [for (final i in inputs) _list(i.rcm)],
    inOwner: [for (final i in inputs) _list(i.owner)],
    inMemoHash: [
      for (final i in inputs)
        _list(_memoHashOf(memoHash: i.memoHash, memo: i.memo))
    ],
    outValue: [for (final o in outputs) _toNum(o.value)],
    outRcm: [for (final o in outputs) _list(o.rcm)],
    outOwner: [for (final o in outputs) _list(o.owner)],
    outMemoHash: [
      for (final o in outputs)
        _list(_memoHashOf(memoHash: o.memoHash, memo: o.memo))
    ],
    nk: _list(nk),
    sibling: [
      for (final p in paths) [for (final x in p.sibling) _list(x)]
    ],
    bit: [for (final p in paths) p.bit],
  );

  return ProofRequest(statement: statement, witness: witness);
}

/// Shield: no inputs; output 0 is the new note, output 1 is a zero-value dummy.
ProofRequest buildShieldWitness({
  required int tokenId,
  required Object amount,
  required OutputNote note,
  required OutputNote dummy,
}) {
  if (note.value != _big(amount)) {
    throw ArgumentError('shield note value must equal the public amount');
  }
  final statement = StatementJson(
    mode: modeShield,
    tokenId: tokenId,
    anchor: _list(_zero32),
    fee: 0,
    exitAmount: _toNum(amount),
    exitRecipient: 0,
    nullifiers: [_list(_zero32), _list(_zero32)],
    commitments: [
      _list(noteCommitment(tokenId, note)),
      _list(noteCommitment(tokenId, dummy)),
    ],
  );
  final witness = WitnessJson(
    tokenId: tokenId,
    fee: 0,
    inValue: const [0, 0],
    inRcm: [_list(_zero32), _list(_zero32)],
    inOwner: [_list(_zero32), _list(_zero32)],
    inMemoHash: [_list(_zero32), _list(_zero32)],
    outValue: [_toNum(note.value), _toNum(dummy.value)],
    outRcm: [_list(note.rcm), _list(dummy.rcm)],
    outOwner: [_list(note.owner), _list(dummy.owner)],
    outMemoHash: [
      _list(_memoHashOf(memoHash: note.memoHash, memo: note.memo)),
      _list(_memoHashOf(memoHash: dummy.memoHash, memo: dummy.memo)),
    ],
    nk: _list(_zero32),
    sibling: [
      [for (var i = 0; i < 32; i++) _list(_zero32)],
      [for (var i = 0; i < 32; i++) _list(_zero32)],
    ],
    bit: [
      List<int>.filled(32, 0),
      List<int>.filled(32, 0),
    ],
  );
  return ProofRequest(statement: statement, witness: witness);
}

/// Unshield: output 0 is change, output 1 is the burn note whose value must
/// equal `exitAmount`; the node credits that amount to `exitRecipient`.
ProofRequest buildUnshieldWitness({
  required int tokenId,
  Object fee = 0,
  required Uint8List nk,
  required List<PlainNote> inputs,
  required OutputNote change,
  required Object exitAmount,
  required Object exitRecipient,
  required List<Uint8List> leaves,
  required Uint8List burnOwner,
}) {
  final base = buildTransferWitness(
    tokenId: tokenId,
    fee: fee,
    nk: nk,
    inputs: inputs,
    outputs: [
      change,
      OutputNote(
        value: _big(exitAmount),
        rcm: randomBytes32(),
        owner: burnOwner,
        memoHash: Uint8List(32),
      ),
    ],
    leaves: leaves,
  );
  return ProofRequest(
    statement: base.statement.copyWith(
      mode: modeUnshield,
      exitAmount: _toNum(exitAmount),
      exitRecipient: exitRecipient,
    ),
    witness: base.witness,
  );
}

// ── Note ciphertext (ML-KEM-768 envelopes) ──────────────────────────────────
//
// Plaintext layout (little-endian):
//   [0] version=1  [1..9] token  [9..17] value  [17..49] rcm
//   [49..81] owner  [81..113] memoHash  [113..115] memo_len  [..] memo

const int noteEncodingVersion = 1;
const int maxMemoLen = 128;
const int notePlaintextHeaderLen = 1 + 8 + 8 + 32 + 32 + 32 + 2;

class DecryptedNote {
  final int tokenId;
  final BigInt value;
  final Uint8List rcm;
  final Uint8List owner;
  final Uint8List memoHash;
  final Uint8List memo;

  const DecryptedNote({
    required this.tokenId,
    required this.value,
    required this.rcm,
    required this.owner,
    required this.memoHash,
    required this.memo,
  });
}

BigInt _readU64Le(Uint8List b, int off) {
  var v = BigInt.zero;
  for (var i = 7; i >= 0; i--) {
    v = (v << 8) | BigInt.from(b[off + i]);
  }
  return v;
}

Uint8List encodeNotePlaintext(int tokenId, OutputNote note) {
  final memo = note.memo ?? Uint8List(0);
  if (memo.length > maxMemoLen) {
    throw ArgumentError('memo exceeds $maxMemoLen bytes');
  }
  final out = Uint8List(notePlaintextHeaderLen + memo.length);
  out[0] = noteEncodingVersion;
  out.setAll(1, _u64le(tokenId));
  out.setAll(9, _u64le(note.value));
  out.setAll(17, note.rcm);
  out.setAll(49, note.owner);
  out.setAll(81, _memoHashOf(memoHash: note.memoHash, memo: note.memo));
  out.setAll(113, _u16le(memo.length));
  out.setAll(115, memo);
  return out;
}

DecryptedNote decodeNotePlaintext(Uint8List bytes) {
  if (bytes.length < notePlaintextHeaderLen) {
    throw ArgumentError('note plaintext too short');
  }
  if (bytes[0] != noteEncodingVersion) {
    throw ArgumentError('unsupported note payload version');
  }
  final memoLen = bytes[113] | (bytes[114] << 8);
  if (memoLen > maxMemoLen) throw ArgumentError('memo too long');
  if (bytes.length != notePlaintextHeaderLen + memoLen) {
    throw ArgumentError('note plaintext has trailing bytes');
  }
  return DecryptedNote(
    tokenId: _readU64Le(bytes, 1).toInt(),
    value: _readU64Le(bytes, 9),
    rcm: Uint8List.fromList(bytes.sublist(17, 49)),
    owner: Uint8List.fromList(bytes.sublist(49, 81)),
    memoHash: Uint8List.fromList(bytes.sublist(81, 113)),
    memo: Uint8List.fromList(bytes.sublist(115)),
  );
}

/// Seal an output note to an ML-KEM-768 public key.
Future<Uint8List> sealOutputNote(
  int tokenId,
  OutputNote note,
  Uint8List recipientPk,
) =>
    wrapSecret(recipientPk, encodeNotePlaintext(tokenId, note));

/// Open an envelope and check it against the expected leaf commitment.
Future<DecryptedNote> openOutputNote(
  Uint8List envelope,
  Uint8List recipientSk,
  Uint8List expectedCommitment,
) async {
  final plaintext = await unwrapSecret(recipientSk, envelope);
  final note = decodeNotePlaintext(plaintext);
  final cm =
      hashNote(note.tokenId, note.value, note.rcm, note.owner, note.memoHash);
  if (toHex(cm) != toHex(expectedCommitment)) {
    throw StateError('envelope does not match the commitment');
  }
  return note;
}

// ── Sync + prove ─────────────────────────────────────────────────────────────

class PoolLeafBytes {
  final int index;
  final String commitment;
  const PoolLeafBytes({required this.index, required this.commitment});
}

/// JSON for the prover, exact for u64 fields. Bigints are emitted as bare JSON
/// integer literals (not quoted) so `exit_recipient` keeps full precision.
String stringifyProofRequest(ProofRequest request) {
  const token = '__spc_bigint__';
  String encode(Object? v) {
    if (v == null) return 'null';
    if (v is BigInt) return '$token$v';
    if (v is bool || v is num || v is String) return jsonEncode(v);
    if (v is List) return '[${v.map(encode).join(',')}]';
    if (v is Map) {
      final entries =
          v.entries.map((e) => '${jsonEncode('${e.key}')}:${encode(e.value)}');
      return '{${entries.join(',')}}';
    }
    return jsonEncode('$v');
  }

  final text = encode({
    'statement': request.statement.toJson(),
    'witness': request.witness.toJson(),
  });
  return text.replaceAll(RegExp('"$token(-?[0-9]+)"'), r'$1');
}

/// Client-side confidential wallet: leaf sync, witness construction and proof
/// submission over a [SierpinskiClient].
class ConfidentialWallet {
  final SierpinskiClient _client;
  final String? _proverUrl;
  final http.Client _http;

  ConfidentialWallet(this._client, {String? proverUrl, http.Client? httpClient})
      : _proverUrl = proverUrl,
        _http = httpClient ?? http.Client();

  /// Fetch every published commitment for a token (paged).
  Future<List<PoolLeafBytes>> syncLeaves(String token) async {
    final all = <PoolLeafBytes>[];
    var from = 0;
    while (true) {
      final page = await _client.getPoolLeaves(token, from: from, limit: 512);
      all.addAll(page.leaves
          .map((l) => PoolLeafBytes(index: l.index, commitment: l.commitment)));
      if (all.length >= page.count || page.leaves.isEmpty) break;
      from = page.from + page.leaves.length;
    }
    return all;
  }

  /// Leaves as raw bytes, in index order, for [buildTree].
  Future<List<Uint8List>> syncLeafBytes(String token) async {
    final leaves = await syncLeaves(token);
    final maxIndex = leaves.fold<int>(-1, (m, l) => l.index > m ? l.index : m);
    final out = List<Uint8List>.generate(maxIndex + 1, (_) => Uint8List(0),
        growable: false);
    for (final leaf in leaves) {
      if (leaf.index >= 0 && leaf.index < out.length) {
        out[leaf.index] = fromHex(leaf.commitment);
      }
    }
    return out;
  }

  /// Fetch leaves, fetch the ciphertexts for them, and return the notes this
  /// wallet can open. Envelopes that do not decrypt or do not match the leaf
  /// commitment are skipped.
  Future<List<PlainNote>> syncNotes(String token, Uint8List recipientSk) async {
    final leaves = await syncLeaves(token);
    final found = <PlainNote>[];
    const pageSize = 16;
    for (var i = 0; i < leaves.length; i += pageSize) {
      final batch = leaves.sublist(
          i, i + pageSize > leaves.length ? leaves.length : i + pageSize);
      final page = await _client
          .getNoteCiphertexts([for (final l in batch) l.commitment]);
      final notes = page['notes'] is List ? page['notes'] as List : const [];
      final byCommitment = <String, List<String>>{};
      for (final n in notes) {
        if (n is Map) {
          final m = Map<String, dynamic>.from(n);
          byCommitment['${m['commitment'] ?? ''}'] = [
            for (final e in (m['envelopes'] as List? ?? const [])) '$e'
          ];
        }
      }
      if (page['truncated'] == true) {
        for (final leaf in batch) {
          if (byCommitment.containsKey(leaf.commitment)) continue;
          final single = await _client.getNoteCiphertext(leaf.commitment);
          byCommitment['${single['commitment'] ?? leaf.commitment}'] = [
            for (final e in (single['envelopes'] as List? ?? const [])) '$e'
          ];
        }
      }
      for (final leaf in batch) {
        final envelopes = byCommitment[leaf.commitment] ?? const <String>[];
        final expected = fromHex(leaf.commitment);
        for (final envHex in envelopes) {
          try {
            final note =
                await openOutputNote(fromHex(envHex), recipientSk, expected);
            found.add(PlainNote(
              index: leaf.index,
              value: note.value,
              rcm: note.rcm,
              owner: note.owner,
              memoHash: note.memoHash,
              memo: note.memo,
            ));
            break;
          } catch (_) {
            // Wrong recipient or forged/tampered envelope; try the next one.
          }
        }
      }
    }
    return found;
  }

  /// Seal each non-zero output to the recipient (and the auditor, for a
  /// regulated token) and publish the ciphertexts under the output commitments.
  Future<void> publishNotes(
    String token,
    int tokenId,
    List<OutputNote> outputs, {
    required Uint8List recipientPk,
    Uint8List? auditorPk,
  }) async {
    for (final output in outputs) {
      if (output.value == BigInt.zero) continue;
      final commitment = toHex(noteCommitment(tokenId, output));
      final envelopes = [
        toHex(await sealOutputNote(tokenId, output, recipientPk))
      ];
      if (auditorPk != null) {
        envelopes.add(toHex(await sealOutputNote(tokenId, output, auditorPk)));
      }
      await _client.submitNotes(
          token: token, commitment: commitment, envelopes: envelopes);
    }
  }

  /// POST a witness to a local/delegated prover and return the hex receipt.
  Future<String> prove(ProofRequest request) async {
    final url = _proverUrl;
    if (url == null || url.isEmpty) {
      throw StateError('no prover configured (set proverUrl)');
    }
    final res = await _http.post(
      Uri.parse('${url.replaceAll(RegExp(r'/+$'), '')}/v1/prove'),
      headers: {'Content-Type': 'application/json'},
      body: stringifyProofRequest(request),
    );
    final body = jsonDecode(res.body) as Map<String, dynamic>;
    final proof = body['proof'];
    if (res.statusCode < 200 || res.statusCode >= 300 || proof == null) {
      throw StateError('${body['error'] ?? 'prover HTTP ${res.statusCode}'}');
    }
    return '$proof';
  }

  /// Build and prove a transfer in one call.
  Future<({ProofRequest request, String proof})> transfer({
    required int tokenId,
    Object fee = 0,
    required Uint8List nk,
    required List<PlainNote> inputs,
    required List<OutputNote> outputs,
    required List<Uint8List> leaves,
    int? productId,
  }) async {
    final request = buildTransferWitness(
      tokenId: tokenId,
      fee: fee,
      nk: nk,
      inputs: inputs,
      outputs: outputs,
      leaves: leaves,
      productId: productId,
    );
    return (request: request, proof: await prove(request));
  }
}

/// Fractal site hosting client + static-site build helpers.
///
/// Mirrors `sdk/ts/src/site.ts` and the node's `site*` RPCs
/// (`zig/src/core/rpc_server/handlers/site.zig`) plus the blob gateway
/// (`services/storage-gateway`) wire shapes from `docs/fractal.md`.
library;

import 'dart:convert';
import 'dart:typed_data';
import 'package:blake3_dart/blake3_dart.dart';
import 'package:http/http.dart' as http;

import 'base58.dart';
import 'bytes.dart';
import 'client.dart';

/// Domain tag for the derived site v3 address. Changing it is chain-breaking.
const String siteAddressDomain = 'sierpinski-site-v3';

/// Domain tag for the v3 address → u64 principal mapping (`address.zig`).
const String addrU64V3Domain = 'sierpinski-address-u64-v3';

/// Full v3 `.sp` address length (44 base58 body + ".sp").
const int siteAddressLen = 47;
const int _siteAddressBodyLen = 44;

const String defaultEntry = '/index.html';
const int periodSecs = 30 * 24 * 60 * 60;
const int maxPeriods = 12;

const Map<String, String> _contentTypes = {
  'html': 'text/html; charset=utf-8',
  'htm': 'text/html; charset=utf-8',
  'css': 'text/css; charset=utf-8',
  'js': 'text/javascript; charset=utf-8',
  'mjs': 'text/javascript; charset=utf-8',
  'json': 'application/json; charset=utf-8',
  'map': 'application/json; charset=utf-8',
  'webmanifest': 'application/manifest+json; charset=utf-8',
  'txt': 'text/plain; charset=utf-8',
  'xml': 'application/xml; charset=utf-8',
  'wasm': 'application/wasm',
  'svg': 'image/svg+xml',
  'png': 'image/png',
  'jpg': 'image/jpeg',
  'jpeg': 'image/jpeg',
  'gif': 'image/gif',
  'webp': 'image/webp',
  'avif': 'image/avif',
  'ico': 'image/x-icon',
  'woff': 'font/woff',
  'woff2': 'font/woff2',
  'ttf': 'font/ttf',
  'otf': 'font/otf',
  'eot': 'application/vnd.ms-fontobject',
  'mp4': 'video/mp4',
  'webm': 'video/webm',
  'mp3': 'audio/mpeg',
  'ogg': 'audio/ogg',
  'wav': 'audio/wav',
  'pdf': 'application/pdf',
  'zip': 'application/zip',
};

/// Content-type by file extension, with a safe octet-stream default.
String contentTypeFor(String path) {
  final clean = path.split(RegExp(r'[?#]')).first;
  final dot = clean.lastIndexOf('.');
  if (dot < 0) return 'application/octet-stream';
  final ext = clean.substring(dot + 1).toLowerCase();
  return _contentTypes[ext] ?? 'application/octet-stream';
}

/// blake3 of raw bytes as lowercase hex.
String hashBytes(List<int> bytes) => toHex(blake3(Uint8List.fromList(bytes)));

/// Normalize a relative file path to a URL path (`/segments`).
String sitePathFor(String relPath) {
  final parts = relPath
      .replaceAll('\\', '/')
      .split('/')
      .where((p) => p.isNotEmpty && p != '.')
      .toList();
  return '/${parts.join('/')}';
}

String _normalizePath(String p) {
  final clean = sitePathFor(p);
  return clean.length > 1 && clean.endsWith('/')
      ? clean.substring(0, clean.length - 1)
      : clean;
}

class ManifestFile {
  final String h;
  final int len;
  final String ct;

  const ManifestFile({required this.h, required this.len, required this.ct});

  Map<String, dynamic> toJson() => {'h': h, 'len': len, 'ct': ct};

  factory ManifestFile.fromJson(Map<String, dynamic> j) => ManifestFile(
        h: j['h']?.toString() ?? '',
        len: (j['len'] as num?)?.toInt() ?? 0,
        ct: j['ct']?.toString() ?? 'application/octet-stream',
      );
}

class Manifest {
  final int v;
  final String entry;
  final String? fallback;
  final Map<String, ManifestFile> files;

  const Manifest({
    this.v = 1,
    required this.entry,
    this.fallback,
    required this.files,
  });

  Map<String, dynamic> toJson() => {
        'v': v,
        'entry': entry,
        if (fallback != null) 'fallback': fallback,
        'files': {for (final e in files.entries) e.key: e.value.toJson()},
      };

  factory Manifest.fromJson(Map<String, dynamic> j) {
    final rawFiles = j['files'];
    final files = <String, ManifestFile>{};
    if (rawFiles is Map) {
      for (final e in rawFiles.entries) {
        if (e.value is Map) {
          files[e.key.toString()] =
              ManifestFile.fromJson(Map<String, dynamic>.from(e.value as Map));
        }
      }
    }
    return Manifest(
      v: (j['v'] as num?)?.toInt() ?? 1,
      entry: j['entry']?.toString() ?? defaultEntry,
      fallback: j['fallback']?.toString(),
      files: files,
    );
  }
}

class SiteRecord {
  final String siteId;

  /// Derived v3 `.sp` address (47 chars), unique per (owner, name).
  final String address;
  final String owner;
  final String name;
  final String manifestHash;
  final String entry;
  final String createdAt;
  final String updatedAt;
  final String expiresAt;

  /// 0 active, 1 parked (expired), 2 retired.
  final int status;

  const SiteRecord({
    required this.siteId,
    this.address = '',
    required this.owner,
    required this.name,
    required this.manifestHash,
    required this.entry,
    required this.createdAt,
    required this.updatedAt,
    required this.expiresAt,
    required this.status,
  });

  factory SiteRecord.fromJson(Map<String, dynamic> j) => SiteRecord(
        siteId: '${j['site_id'] ?? ''}',
        address: '${j['address'] ?? ''}',
        owner: '${j['owner'] ?? ''}',
        name: '${j['name'] ?? ''}',
        manifestHash: '${j['manifest_hash'] ?? ''}',
        entry: '${j['entry'] ?? ''}',
        createdAt: '${j['created_at'] ?? ''}',
        updatedAt: '${j['updated_at'] ?? ''}',
        expiresAt: '${j['expires_at'] ?? ''}',
        status: (j['status'] as num?)?.toInt() ?? 0,
      );
}

class SitePublishResult {
  final String status;
  final bool pending;

  const SitePublishResult({required this.status, required this.pending});
}

class BuiltSite {
  final Manifest manifest;
  final String manifestHash;
  final Uint8List manifestBytes;

  /// Unique blobs by hash → bytes.
  final Map<String, Uint8List> blobs;

  /// All files: url path → bytes.
  final Map<String, Uint8List> files;

  const BuiltSite({
    required this.manifest,
    required this.manifestHash,
    required this.manifestBytes,
    required this.blobs,
    required this.files,
  });
}

class UploadStats {
  final int uploaded;
  final int skipped;
  final int bytes;

  const UploadStats({
    required this.uploaded,
    required this.skipped,
    required this.bytes,
  });
}

/// Build a manifest + blob map from an in-memory file map (path → bytes).
BuiltSite buildManifest(
  Map<String, List<int>> files, {
  String entry = defaultEntry,
  String? fallback,
}) {
  final normEntry = _normalizePath(entry);
  final outFiles = <String, ManifestFile>{};
  final blobs = <String, Uint8List>{};

  final keys = files.keys.toList()..sort();
  for (final rel in keys) {
    final bytes = Uint8List.fromList(files[rel]!);
    final path = _normalizePath(sitePathFor(rel));
    final hash = hashBytes(bytes);
    final ct = contentTypeFor(path);
    outFiles[path] = ManifestFile(h: hash, len: bytes.length, ct: ct);
    blobs.putIfAbsent(hash, () => bytes);
  }

  String? resolvedFallback;
  if (fallback != null) {
    resolvedFallback = _normalizePath(fallback);
  } else if (outFiles.containsKey(normEntry)) {
    resolvedFallback = normEntry;
  } else if (outFiles.containsKey(defaultEntry)) {
    resolvedFallback = defaultEntry;
  }

  final manifest = Manifest(
    v: 1,
    entry: normEntry,
    fallback: resolvedFallback,
    files: outFiles,
  );
  final manifestBytes =
      Uint8List.fromList(utf8.encode(jsonEncode(manifest.toJson())));
  return BuiltSite(
    manifest: manifest,
    manifestHash: hashBytes(manifestBytes),
    manifestBytes: manifestBytes,
    blobs: blobs,
    files: {
      for (final e in outFiles.entries) e.key: blobs[e.value.h]!,
    },
  );
}

class UploadResult {
  final http.Client client;

  UploadResult(this.client);
}

Future<bool> _headExists(http.Client c, String url) async {
  try {
    final res = await c.head(Uri.parse(url));
    return res.statusCode >= 200 && res.statusCode < 300;
  } catch (_) {
    return false;
  }
}

Future<UploadStats> _uploadHashes(
  Map<String, Uint8List> entries,
  String gatewayUrl, {
  String? writeToken,
  bool skipExisting = true,
  http.Client? client,
  void Function(int done, int total, String hash)? onProgress,
}) async {
  final base = gatewayUrl.replaceAll(RegExp(r'/$'), '');
  final c = client ?? http.Client();
  final own = client == null;
  var uploaded = 0;
  var skipped = 0;
  var bytes = 0;
  var done = 0;
  final total = entries.length;
  try {
    for (final e in entries.entries) {
      final hash = e.key;
      final data = e.value;
      if (skipExisting && await _headExists(c, '$base/blob/$hash')) {
        skipped++;
        done++;
        onProgress?.call(done, total, hash);
        continue;
      }
      final headers = <String, String>{
        'content-type': 'application/octet-stream',
        if (writeToken != null) 'authorization': 'Bearer $writeToken',
      };
      final res = await c.put(Uri.parse('$base/blob/$hash'),
          headers: headers, body: data);
      if (res.statusCode < 200 || res.statusCode >= 300) {
        throw Exception(
            'gateway PUT /blob/$hash failed: HTTP ${res.statusCode} ${res.body}');
      }
      uploaded++;
      bytes += data.length;
      done++;
      onProgress?.call(done, total, hash);
    }
  } finally {
    if (own) c.close();
  }
  return UploadStats(uploaded: uploaded, skipped: skipped, bytes: bytes);
}

/// Upload all unique blobs + the manifest to a blob gateway.
Future<UploadStats> uploadSite(
  BuiltSite site,
  String gatewayUrl, {
  String? writeToken,
  bool skipExisting = true,
  http.Client? client,
  void Function(int done, int total, String hash)? onProgress,
}) {
  final all = <String, Uint8List>{...site.blobs};
  all[site.manifestHash] = site.manifestBytes;
  return _uploadHashes(
    all,
    gatewayUrl,
    writeToken: writeToken,
    skipExisting: skipExisting,
    client: client,
    onProgress: onProgress,
  );
}

/// Upload only the file blobs (without the manifest).
Future<UploadStats> uploadBlobs(
  Map<String, List<int>> files,
  String gatewayUrl, {
  String? writeToken,
  bool skipExisting = true,
  http.Client? client,
  void Function(int done, int total, String hash)? onProgress,
}) {
  final site = buildManifest(files);
  return _uploadHashes(
    site.blobs,
    gatewayUrl,
    writeToken: writeToken,
    skipExisting: skipExisting,
    client: client,
    onProgress: onProgress,
  );
}

int _periods(int? p) {
  if (p == null || p < 1) return 1;
  return p > maxPeriods ? maxPeriods : p;
}

/// Fractal site RPC client (mirrors `site.zig` / TS `SiteClient`).
class SiteClient {
  final SierpinskiClient client;

  /// Default owner address / caller principal for writes.
  final String? address;

  SiteClient(this.client, {this.address});

  Map<String, dynamic> _caller(String? addr) {
    final a = addr ?? address;
    return a != null ? {'address': a, 'caller_principal': a} : {};
  }

  /// Publish (create or update) a site pointing at a manifest hash.
  Future<SitePublishResult> publish({
    required String name,
    required String manifestHash,
    String entry = defaultEntry,
    int? periods,
    String? address,
  }) async {
    final r = await client.rpc<Object?>('sitePublish', {
      ..._caller(address),
      'name': name,
      'manifest_hash': manifestHash,
      'entry': entry,
      'periods': _periods(periods),
    });
    final m = r is Map ? r : const {};
    return SitePublishResult(
      status: '${m['status'] ?? ''}',
      pending: m['pending'] == true,
    );
  }

  /// Renew a site for `periods` (1..12) months.
  Future<SitePublishResult> renew({
    required Object siteId,
    int? periods,
    String? address,
  }) async {
    final r = await client.rpc<Object?>('siteRenew', {
      ..._caller(address),
      'site_id': '$siteId',
      'periods': _periods(periods),
    });
    final m = r is Map ? r : const {};
    return SitePublishResult(
      status: '${m['status'] ?? ''}',
      pending: m['pending'] == true,
    );
  }

  /// Attach a custom domain (pays the domain fee, starts the DNS challenge).
  Future<SitePublishResult> addDomain({
    required Object siteId,
    required String domain,
    String? challenge,
    int? periods,
    String? address,
  }) async {
    final r = await client.rpc<Object?>('siteDomainAdd', {
      ..._caller(address),
      'site_id': '$siteId',
      'domain': domain,
      if (challenge != null) 'challenge': challenge,
      'periods': _periods(periods),
    });
    final m = r is Map ? r : const {};
    return SitePublishResult(
      status: '${m['status'] ?? ''}',
      pending: m['pending'] == true,
    );
  }

  /// Verify a pending custom domain's DNS TXT challenge (`siteDomainVerify`).
  Future<SitePublishResult> verifyDomain({
    required String domain,
    String? address,
  }) async {
    final r = await client.rpc<Object?>('siteDomainVerify', {
      ..._caller(address),
      'domain': domain,
    });
    final m = r is Map ? r : const {};
    return SitePublishResult(
      status: '${m['status'] ?? ''}',
      pending: m['pending'] == true,
    );
  }

  /// DNS TXT records the node resolver sees for a name (`dnsResolve`).
  Future<({String name, List<String> txt})> dnsResolve(String name) async {
    final r = await client.rpc<Object?>('dnsResolve', {'name': name});
    final m = r is Map ? r : const {};
    final raw = m['txt'];
    final txt = <String>[
      if (raw is List)
        for (final t in raw) '$t',
    ];
    return (name: '${m['name'] ?? name}', txt: txt);
  }

  /// Prepare a site write for wallet signing (`sitePrepare`): returns the op
  /// hash, the `now` the op encodes, and the state-op preimage to sign.
  Future<Map<String, dynamic>> prepare({
    required String op,
    required String address,
    required int nonce,
    int? now,
    Map<String, Object?> extra = const {},
  }) async {
    final r = await client.rpc<Object?>('sitePrepare', {
      ...extra,
      'op': op,
      'address': address,
      'caller_principal': address,
      'nonce': nonce,
      if (now != null) 'now': now,
    });
    return r is Map ? Map<String, dynamic>.from(r) : <String, dynamic>{};
  }

  /// Detach a custom domain.
  Future<SitePublishResult> removeDomain({
    required String domain,
    String? address,
  }) async {
    final r = await client.rpc<Object?>('siteDomainDel', {
      ..._caller(address),
      'domain': domain,
    });
    final m = r is Map ? r : const {};
    return SitePublishResult(
      status: '${m['status'] ?? ''}',
      pending: m['pending'] == true,
    );
  }

  /// Retire (park/delete) a site owned by the caller.
  Future<SitePublishResult> retire({
    required Object siteId,
    String? address,
  }) async {
    final r = await client.rpc<Object?>('siteRetire', {
      ..._caller(address),
      'site_id': '$siteId',
    });
    final m = r is Map ? r : const {};
    return SitePublishResult(
      status: '${m['status'] ?? ''}',
      pending: m['pending'] == true,
    );
  }

  /// Fetch a site record by name, by id, or by its derived v3 address.
  Future<SiteRecord> get(
      {String? name, Object? siteId, String? address}) async {
    final params = name != null
        ? {'name': name}
        : address != null
            ? {'address': address}
            : {'site_id': '$siteId'};
    final r = await client.rpc<Object?>('siteGet', params);
    final m = r is Map ? Map<String, dynamic>.from(r) : <String, dynamic>{};
    return SiteRecord.fromJson(m);
  }

  /// List sites, optionally filtered by owner address.
  Future<({int total, List<SiteRecord> sites})> list({
    String? address,
    int? offset,
    int? limit,
  }) async {
    final r = await client.rpc<Object?>('siteList', {
      if (address != null) 'address': address,
      if (offset != null) 'offset': offset,
      if (limit != null) 'limit': limit,
    });
    final m = r is Map ? r : const {};
    final raw = m['sites'];
    final sites = <SiteRecord>[];
    if (raw is List) {
      for (final item in raw) {
        if (item is Map) {
          sites.add(SiteRecord.fromJson(Map<String, dynamic>.from(item)));
        }
      }
    }
    return (total: (m['total'] as num?)?.toInt() ?? sites.length, sites: sites);
  }

  /// Resolve a host (`<name>.spcapp.net` or a custom domain) to a site.
  Future<({bool found, String? siteId, String? address, int? status})>
      resolveHost(String host) async {
    final r = await client.rpc<Object?>('resolveSite', {'host': host});
    final m = r is Map ? r : const {};
    if (m['found'] != true) {
      return (found: false, siteId: null, address: null, status: null);
    }
    final addr = m['address'];
    return (
      found: true,
      siteId: '${m['site_id'] ?? ''}',
      address: addr is String && addr.isNotEmpty ? addr : null,
      status: (m['status'] as num?)?.toInt() ?? 0,
    );
  }
}

final RegExp _v3AddressRe = RegExp(r'^[1-9A-HJ-NP-Za-km-z]{44}\.sp$');

/// True when [addr] is a well-formed 47-char v3 `.sp` address.
bool isV3SpAddress(String addr) => _v3AddressRe.hasMatch(addr);

/// v3 address → u64 principal, mirroring `address.toU64Blake3V3`:
///   u64 = LE_u64( blake3("sierpinski-address-u64-v3" ‖ body)[0..8] )
BigInt addressToPrincipal(String address) {
  if (!isV3SpAddress(address)) {
    throw FormatException('invalid v3 .sp address: $address');
  }
  final body = address.substring(0, _siteAddressBodyLen);
  final preimage = <int>[
    ...utf8.encode(addrU64V3Domain),
    ...utf8.encode(body),
  ];
  final digest = blake3(Uint8List.fromList(preimage));
  var out = BigInt.zero;
  for (var i = 7; i >= 0; i--) {
    out = (out << 8) | BigInt.from(digest[i]);
  }
  return out;
}

/// Derived v3 `.sp` address for a site from the owner's u64 principal:
///   body = Base58(blake3("sierpinski-site-v3" ‖ owner_le64 ‖ name)[0..32])
///          left-padded with '1' to 44 chars, then ".sp".
///
/// Must match `SiteEngine.deriveSiteAddress` in the Zig node byte-for-byte.
String siteAddressFromPrincipal(BigInt owner, String name) {
  if (owner < BigInt.zero || owner >= (BigInt.one << 64)) {
    throw ArgumentError('owner principal out of u64 range');
  }
  final preimage = <int>[
    ...utf8.encode(siteAddressDomain),
    for (var i = 0; i < 8; i++)
      ((owner >> (8 * i)) & BigInt.from(0xff)).toInt(),
    ...utf8.encode(name),
  ];
  final digest = blake3(Uint8List.fromList(preimage));
  final body = base58Encode(digest).padLeft(_siteAddressBodyLen, '1');
  return '$body.sp';
}

/// Derived v3 `.sp` address for a site from the owner's `.sp` address.
String siteAddress(String ownerAddress, String name) =>
    siteAddressFromPrincipal(addressToPrincipal(ownerAddress), name);

/// The DNS TXT record name/value a domain owner publishes to prove control.
({String name, String type, String value}) domainTxtRecord(
    String domain, String challengeHex) {
  return (
    name: '_fractal.$domain',
    type: 'TXT',
    value: 'fractal-verify=${challengeHex.toLowerCase()}',
  );
}

/// The site host suffix on the public chain (mainnet): `spcapp.net`.
const String siteHostSuffixMainnet = 'spcapp.net';

/// The site host suffix on the public test network (chain id 2): `spcapp.dev`.
const String siteHostSuffixTestnet = 'spcapp.dev';

/// The site host suffix for a chain id — mirrors `SiteEngine.hostSuffixForChain`
/// on the node: the test network (chain id 2) uses `spcapp.dev`, everything else
/// (mainnet = 1, devnet, permissioned) uses `spcapp.net`.
String siteHostSuffixForChain(Object chainId) =>
    (chainId is BigInt ? chainId == BigInt.from(2) : chainId == 2)
        ? siteHostSuffixTestnet
        : siteHostSuffixMainnet;

/// Default public hostname for a site name.
String siteHost(String name, {String suffix = siteHostSuffixMainnet}) =>
    'https://$name.$suffix';

/// Validate a DNS-label site name: `[a-z0-9-]{1,63}`, no leading/trailing hyphen.
bool isValidSiteName(String name) =>
    RegExp(r'^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$').hasMatch(name);

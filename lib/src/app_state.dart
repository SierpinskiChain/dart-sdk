/// App Namespace client — typed surface over the `app*` RPCs plus the S3 grant
/// helpers. Mirrors `sdk/ts/src/app-state.ts`.
///
/// Reads accept an optional wallet session (S6) so an app can list/get without
/// prompting the wallet on every call; writes always need a per-call signature.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'app_grant.dart';
import 'bytes.dart';
import 'client.dart';
import 'types.dart' show NodeEventHandler, UnsubscribeFn;

export 'app_grant.dart'
    show
        appKeyLen,
        grantPlaintextLen,
        grantCommitmentDomain,
        grantEnvelopeLen,
        AppGrantBinding,
        AppGrantOpening,
        sealAppGrant,
        openAppGrant,
        appGrantCommitment,
        appGrantCommitmentHex;

/// Configuration for [AppStateClient].
class AppStateClientConfig {
  final String nodeUrl;
  final List<String> fallbackNodeUrls;
  final String authToken;
  final Duration timeout;
  final int maxRetries;
  final Duration retryDelay;
  final String idempotencyKeyPrefix;
  final bool retryUnsafeMethods;
  final String? wsUrl;
  final Duration reconnectInterval;

  /// Read calls carry this `min_height` unless overridden.
  final int? defaultMinHeight;

  const AppStateClientConfig({
    required this.nodeUrl,
    this.fallbackNodeUrls = const [],
    this.authToken = '',
    this.timeout = const Duration(seconds: 10),
    this.maxRetries = 1,
    this.retryDelay = Duration.zero,
    this.idempotencyKeyPrefix = '',
    this.retryUnsafeMethods = false,
    this.wsUrl,
    this.reconnectInterval = const Duration(seconds: 3),
    this.defaultMinHeight,
  });

  SierpinskiClientConfig toClientConfig() => SierpinskiClientConfig(
        nodeUrl: nodeUrl,
        fallbackNodeUrls: fallbackNodeUrls,
        authToken: authToken,
        timeout: timeout,
        maxRetries: maxRetries,
        retryDelay: retryDelay,
        idempotencyKeyPrefix: idempotencyKeyPrefix,
        retryUnsafeMethods: retryUnsafeMethods,
        wsUrl: wsUrl,
        reconnectInterval: reconnectInterval,
      );
}

/// App namespace roles.
const String appRoleReader = 'reader';
const String appRoleWriter = 'writer';
const String appRoleAdmin = 'admin';

/// Wallet-signed read session fields (see [createSessionStatement]).
class AppSession {
  final String pubkeyHex;
  final String signatureHex;
  final Object expiryMs; // int | BigInt
  final Object nonce; // int | BigInt
  final int? alg;
  final int? sigVersion;

  const AppSession({
    required this.pubkeyHex,
    required this.signatureHex,
    required this.expiryMs,
    required this.nonce,
    this.alg,
    this.sigVersion,
  });
}

/// One entry returned by [AppStateClient.get] / [AppStateClient.list].
class AppEntry {
  /// Raw key as returned by the node: a UTF-8 string normally, or hex when
  /// [keyEncoding] is `"hex"`.
  final String key;

  /// Key bytes. Use these for hashing/roots; [key] may be hex for reserved rows.
  final Uint8List keyBytes;
  final String keyEncoding; // 'utf8' | 'hex'
  final Uint8List value;
  final String hex;

  const AppEntry({
    required this.key,
    required this.keyBytes,
    required this.keyEncoding,
    required this.value,
    required this.hex,
  });
}

class AppCreateResult {
  final String status;
  final BigInt namespaceId;
  final String appId;
  final int schemaVersion;
  final int height;
  const AppCreateResult({
    required this.status,
    required this.namespaceId,
    required this.appId,
    required this.schemaVersion,
    required this.height,
  });
}

class AppPutResult {
  final String status;
  final BigInt namespaceId;
  final String key;
  final String opId;
  final int chunks;
  final int bytes;
  final int height;
  const AppPutResult({
    required this.status,
    required this.namespaceId,
    required this.key,
    required this.opId,
    required this.chunks,
    required this.bytes,
    required this.height,
  });
}

class AppRootResult {
  final BigInt namespaceId;
  final String rootHex;
  final int keyVersion;
  const AppRootResult({
    required this.namespaceId,
    required this.rootHex,
    required this.keyVersion,
  });
}

class AppMutationResult {
  final String status;
  final BigInt namespaceId;
  final String? member;
  final String? role;
  final int? keyVersion;
  final int height;
  const AppMutationResult({
    required this.status,
    required this.namespaceId,
    this.member,
    this.role,
    this.keyVersion,
    required this.height,
  });
}

/// Result of `appFreeze` / `appUnfreeze` / `appRetire`.
class AppFlagResult {
  final String status;
  final BigInt namespaceId;
  final bool? frozen;
  final bool? retired;
  final int height;
  const AppFlagResult({
    required this.status,
    required this.namespaceId,
    this.frozen,
    this.retired,
    required this.height,
  });
}

/// One wallet-signed op proof, submitted alongside a write.
class StateOpProofInput {
  final String pubkey;
  final String signature;
  final Object nonce; // int | BigInt

  /// 1 = Ed25519, 2 = ML-DSA-87.
  final int? alg;
  final int? sigVersion;

  const StateOpProofInput({
    required this.pubkey,
    required this.signature,
    required this.nonce,
    this.alg,
    this.sigVersion,
  });
}

/// One wire op the node will emit, with the exact bytes a wallet must sign.
class PreparedOp {
  final int index;
  final int opType;
  final String opHash;
  final BigInt nonce;
  final String preimage;
  const PreparedOp({
    required this.index,
    required this.opType,
    required this.opHash,
    required this.nonce,
    required this.preimage,
  });
}

class PreparedBatch {
  final String op;
  final BigInt principal;
  final int count;
  final List<PreparedOp> ops;
  const PreparedBatch({
    required this.op,
    required this.principal,
    required this.count,
    required this.ops,
  });
}

/// Params for [AppStateClient.prepare]; mirrors the matching write call.
class PrepareParams {
  final String
      op; // appPut | appCreate | appGrant | appRevoke | appFreeze | appUnfreeze | appRetire
  final Object? namespaceId; // BigInt | int
  final String? key;
  final String? address;
  final Object? value; // Uint8List | String
  final String? encoding; // 'utf8' | 'hex'
  final Uint8List? opId;
  final Object nonce; // int | BigInt
  final String? appId;
  final int? schemaVersion;
  final String? member;
  final String? role;
  final int? keyVersion;
  final String? commitment;

  const PrepareParams({
    required this.op,
    this.namespaceId,
    this.key,
    this.address,
    this.value,
    this.encoding,
    this.opId,
    required this.nonce,
    this.appId,
    this.schemaVersion,
    this.member,
    this.role,
    this.keyVersion,
    this.commitment,
  });
}

const String _chainIdSeparator = '|';
const String _sessionDomain = 'spc-caller-session-v1';

/// The exact statement a wallet signs for read-only access:
/// `spc-caller-session-v1|chain|address|expiry_ms|nonce`.
String createSessionStatement(
  Object chainId,
  String address,
  Object expiryMs,
  Object nonce,
) {
  return [
    _sessionDomain,
    '$chainId',
    address,
    '$expiryMs',
    '$nonce',
  ].join(_chainIdSeparator);
}

/// Non-negative integer as a decimal string (matches TS `toWireInteger` here,
/// which returns a string for app-state params).
String _toWireInteger(Object value, String field) {
  if (value is BigInt) {
    if (value.isNegative) throw ArgumentError('$field must be non-negative');
    return value.toString();
  }
  if (value is int) {
    if (value < 0) throw ArgumentError('$field must be a non-negative integer');
    return '$value';
  }
  throw ArgumentError('$field must be a non-negative integer');
}

Map<String, Object?> _sessionParams(AppSession? session) {
  if (session == null) return const {};
  final out = <String, Object?>{
    'caller_session_pubkey': session.pubkeyHex,
    'caller_session_signature': session.signatureHex,
    'caller_session_expiry': _toWireInteger(session.expiryMs, 'expiryMs'),
    'caller_session_nonce': _toWireInteger(session.nonce, 'nonce'),
  };
  if (session.alg != null) out['caller_session_alg'] = session.alg;
  if (session.sigVersion != null) {
    out['caller_session_sig_version'] = session.sigVersion;
  }
  return out;
}

BigInt _asBigInt(Object? value) {
  if (value is BigInt) return value;
  if (value is num) return BigInt.from(value.truncate());
  if (value is String && value.isNotEmpty) {
    return BigInt.tryParse(value) ?? BigInt.zero;
  }
  return BigInt.zero;
}

int _asNumber(Object? value) {
  if (value is num && value.isFinite) return value.truncate();
  if (value is String) {
    final n = int.tryParse(value);
    if (n != null) return n;
  }
  return 0;
}

int? _asOptionalNumber(Object? value) =>
    value == null ? null : _asNumber(value);

Uint8List _asBytes(Object? value) {
  if (value is Uint8List) return value;
  if (value is List<int>) return Uint8List.fromList(value);
  return const <int>[] is Uint8List ? (value as Uint8List) : Uint8List(0);
}

String _hexOf(Uint8List bytes) => toHex(bytes);

Map<String, Object?> _proofsParams(List<StateOpProofInput>? proofs) {
  if (proofs == null || proofs.isEmpty) return const {};
  return {
    'proofs': [
      for (final p in proofs)
        {
          'pubkey': p.pubkey,
          'signature': p.signature,
          'nonce': _toWireInteger(p.nonce, 'nonce'),
          if (p.alg != null) 'alg': p.alg,
          if (p.sigVersion != null) 'sig_version': p.sigVersion,
        },
    ],
  };
}

/// Normalise a put payload to the wire `{ value, encoding }` pair.
({String value, String encoding}) _encodePutValue(
    Object value, String? encoding) {
  if (value is String) {
    return encoding == 'hex'
        ? (value: value, encoding: 'hex')
        : (value: value, encoding: 'utf8');
  }
  return (value: _hexOf(_asBytes(value)), encoding: 'hex');
}

Map<String, Object?> _prepareWireParams(PrepareParams params) {
  final nonce = _toWireInteger(params.nonce, 'nonce');
  switch (params.op) {
    case 'appCreate':
      return {
        'op': params.op,
        'app_id': params.appId,
        'address': params.address,
        'schema_version': params.schemaVersion ?? 1,
        'nonce': nonce,
      };
    case 'appPut':
      final encoded = _encodePutValue(params.value!, params.encoding);
      return {
        'op': params.op,
        'namespace_id': _toWireInteger(params.namespaceId!, 'namespaceId'),
        'key': params.key,
        'address': params.address,
        'value': encoded.value,
        'encoding': encoded.encoding,
        if (params.opId != null) 'op_id': _hexOf(params.opId!),
        'nonce': nonce,
      };
    case 'appGrant':
      return {
        'op': params.op,
        'namespace_id': _toWireInteger(params.namespaceId!, 'namespaceId'),
        'address': params.address,
        'member': params.member,
        'role': params.role,
        'key_version': params.keyVersion ?? 1,
        'commitment': params.commitment,
        'nonce': nonce,
      };
    case 'appRevoke':
      return {
        'op': params.op,
        'namespace_id': _toWireInteger(params.namespaceId!, 'namespaceId'),
        'address': params.address,
        'member': params.member,
        'nonce': nonce,
      };
    case 'appFreeze':
    case 'appUnfreeze':
    case 'appRetire':
      return {
        'op': params.op,
        'namespace_id': _toWireInteger(params.namespaceId!, 'namespaceId'),
        'address': params.address,
        'nonce': nonce,
      };
    default:
      throw ArgumentError('unknown op: ${params.op}');
  }
}

/// A fresh 16-byte `op_id`; reuse it across retries.
Uint8List newOpId() {
  final rng = Random.secure();
  final out = Uint8List(16);
  for (var i = 0; i < 16; i++) {
    out[i] = rng.nextInt(256);
  }
  return out;
}

/// Submit with retries, re-running the *same* closure so the caller's `opId`
/// (built once, outside the closure) is reused and the server dedupes the retry.
Future<T> submitWithRetry<T>(
  Future<T> Function() submit, {
  int attempts = 3,
  Duration delay = const Duration(milliseconds: 250),
}) async {
  Object? lastError;
  final count = attempts < 1 ? 1 : attempts;
  for (var i = 0; i < count; i++) {
    try {
      return await submit();
    } catch (err) {
      lastError = err;
      if (i + 1 < count && delay > Duration.zero) {
        await Future<void>.delayed(delay);
      }
    }
  }
  Error.throwWithStackTrace(lastError!, StackTrace.current);
}

/// Typed App Namespace client.
class AppStateClient {
  final SierpinskiClient _sdk;
  final int? _defaultMinHeight;

  AppStateClient(AppStateClientConfig config, {SierpinskiClient? sdk})
      : _sdk = sdk ?? SierpinskiClient(config.toClientConfig()),
        _defaultMinHeight = config.defaultMinHeight;

  /// The underlying RPC client (for `height()`/`subscribeBlocks()` helpers).
  SierpinskiClient get rpcClient => _sdk;

  /// Build the exact wire ops for a write and return the preimage a wallet signs
  /// for each one. The same `op` and params must be passed to the write call
  /// together with the resulting [StateOpProofInput]s.
  Future<PreparedBatch> prepare(PrepareParams params) async {
    final raw = await _sdk.rpc<Map<String, dynamic>>(
        'appPrepare', _prepareWireParams(params));
    final items = raw['ops'] is List ? raw['ops'] as List : const [];
    return PreparedBatch(
      op: '${raw['op'] ?? params.op}',
      principal: _asBigInt(raw['principal']),
      count: _asNumber(raw['count']),
      ops: [
        for (var i = 0; i < items.length; i++)
          () {
            final obj = items[i] is Map
                ? Map<String, dynamic>.from(items[i] as Map)
                : <String, dynamic>{};
            return PreparedOp(
              index: obj['index'] == null ? i : _asNumber(obj['index']),
              opType: _asNumber(obj['op_type']),
              opHash: '${obj['op_hash'] ?? ''}',
              nonce: _asBigInt(obj['nonce']),
              preimage: '${obj['preimage'] ?? ''}',
            );
          }(),
      ],
    );
  }

  Future<AppCreateResult> createApp({
    required String appId,
    required String address,
    int? schemaVersion,
    AppSession? session,
    List<StateOpProofInput>? proofs,
  }) async {
    final r = await _sdk.rpc<Map<String, dynamic>>('appCreate', {
      'app_id': appId,
      'address': address,
      'schema_version': schemaVersion ?? 1,
      ..._sessionParams(session),
      ..._proofsParams(proofs),
    });
    return AppCreateResult(
      status: '${r['status'] ?? ''}',
      namespaceId: _asBigInt(r['namespace_id']),
      appId: '${r['app_id'] ?? appId}',
      schemaVersion: _asNumber(r['schema_version']),
      height: _asNumber(r['height']),
    );
  }

  Future<AppEntry> get({
    required Object namespaceId, // BigInt | int
    required String key,
    required String address,
    int? minHeight,
    AppSession? session,
  }) async {
    final raw = await _sdk.rpc<Map<String, dynamic>>('appGet', {
      'namespace_id': _toWireInteger(namespaceId, 'namespaceId'),
      'key': key,
      'address': address,
      'min_height': minHeight ?? _defaultMinHeight,
      ..._sessionParams(session),
    });
    final hex = '${raw['value'] ?? ''}';
    return AppEntry(
      key: key,
      keyBytes: Uint8List.fromList(utf8.encode(key)),
      keyEncoding: 'utf8',
      value: fromHex(hex),
      hex: hex,
    );
  }

  Future<({int total, List<AppEntry> items})> list({
    required Object namespaceId,
    required String address,
    String? prefix,
    int? offset,
    int? limit,
    bool? includeReserved,
    int? minHeight,
    AppSession? session,
  }) async {
    final raw = await _sdk.rpc<Map<String, dynamic>>('appList', {
      'namespace_id': _toWireInteger(namespaceId, 'namespaceId'),
      'address': address,
      'prefix': prefix,
      'offset': offset,
      'limit': limit,
      'include_reserved': includeReserved,
      'min_height': minHeight ?? _defaultMinHeight,
      ..._sessionParams(session),
    });
    final items = raw['items'] is List ? raw['items'] as List : const [];
    return (
      total: _asNumber(raw['total']),
      items: [
        for (final item in items)
          if (item is Map)
            () {
              final obj = Map<String, dynamic>.from(item);
              final hex = '${obj['value'] ?? ''}';
              final keyHex =
                  obj['key_hex'] is String ? obj['key_hex'] as String : null;
              return AppEntry(
                key: keyHex ?? '${obj['key'] ?? ''}',
                keyBytes: keyHex != null
                    ? fromHex(keyHex)
                    : Uint8List.fromList(utf8.encode('${obj['key'] ?? ''}')),
                keyEncoding: keyHex != null ? 'hex' : 'utf8',
                value: fromHex(hex),
                hex: hex,
              );
            }(),
      ],
    );
  }

  Future<AppPutResult> put({
    required Object namespaceId,
    required String key,
    required String address,
    required Object value, // Uint8List | String
    String? encoding, // 'utf8' | 'hex'
    Uint8List? opId,
    AppSession? session,
    List<StateOpProofInput>? proofs,
  }) async {
    final encoded = _encodePutValue(value, encoding);
    final raw = await _sdk.rpc<Map<String, dynamic>>('appPut', {
      'namespace_id': _toWireInteger(namespaceId, 'namespaceId'),
      'key': key,
      'address': address,
      'value': encoded.value,
      'encoding': encoded.encoding,
      'op_id': opId != null ? _hexOf(opId) : null,
      ..._sessionParams(session),
      ..._proofsParams(proofs),
    });
    return AppPutResult(
      status: '${raw['status'] ?? ''}',
      namespaceId: _asBigInt(raw['namespace_id']),
      key: '${raw['key'] ?? key}',
      opId: '${raw['op_id'] ?? ''}',
      chunks: _asNumber(raw['chunks']),
      bytes: _asNumber(raw['bytes']),
      height: _asNumber(raw['height']),
    );
  }

  /// Current node height (used by replicas to respect `min_height`).
  Future<int> height() => _sdk.blockNumber();

  /// Subscribe to committed-block events (replica sync trigger).
  UnsubscribeFn subscribeBlocks(NodeEventHandler handler) =>
      _sdk.subscribe('blocks', handler);

  /// Wait until the node reports at least [minHeight]. Polls with backoff.
  Future<void> waitForHeight(int minHeight,
      {Duration timeout = const Duration(seconds: 120),
      Duration poll = const Duration(milliseconds: 500)}) async {
    final deadline = DateTime.now().add(timeout);
    var delay = poll;
    while (true) {
      final current = await height();
      if (current >= minHeight) return;
      if (!DateTime.now().isBefore(deadline)) {
        throw StateError(
            'node did not reach height $minHeight (last $current)');
      }
      await Future<void>.delayed(delay);
      final next = (delay.inMilliseconds * 1.5).round();
      delay = Duration(milliseconds: next > 4000 ? 4000 : next);
    }
  }

  Future<AppRootResult> root(Object namespaceId) async {
    final raw = await _sdk.rpc<Map<String, dynamic>>('appRoot', {
      'namespace_id': _toWireInteger(namespaceId, 'namespaceId'),
    });
    return AppRootResult(
      namespaceId: _asBigInt(raw['namespace_id']),
      rootHex: '${raw['root'] ?? ''}',
      keyVersion: _asNumber(raw['key_version']),
    );
  }

  Future<AppMutationResult> grant({
    required Object namespaceId,
    required String address,
    required String member,
    required String role,
    int? keyVersion,
    String? commitment,
    AppSession? session,
    List<StateOpProofInput>? proofs,
  }) async {
    final raw = await _sdk.rpc<Map<String, dynamic>>('appGrant', {
      'namespace_id': _toWireInteger(namespaceId, 'namespaceId'),
      'address': address,
      'member': member,
      'role': role,
      'key_version': keyVersion ?? 1,
      'commitment': commitment,
      ..._sessionParams(session),
      ..._proofsParams(proofs),
    });
    return AppMutationResult(
      status: '${raw['status'] ?? ''}',
      namespaceId: _asBigInt(raw['namespace_id']),
      member: raw['member'] == null ? null : '${raw['member']}',
      role: raw['role'] == null ? null : '${raw['role']}',
      keyVersion: _asOptionalNumber(raw['key_version']),
      height: _asNumber(raw['height']),
    );
  }

  Future<AppMutationResult> revoke({
    required Object namespaceId,
    required String address,
    required String member,
    AppSession? session,
    List<StateOpProofInput>? proofs,
  }) async {
    final raw = await _sdk.rpc<Map<String, dynamic>>('appRevoke', {
      'namespace_id': _toWireInteger(namespaceId, 'namespaceId'),
      'address': address,
      'member': member,
      ..._sessionParams(session),
      ..._proofsParams(proofs),
    });
    return AppMutationResult(
      status: '${raw['status'] ?? ''}',
      namespaceId: _asBigInt(raw['namespace_id']),
      member: raw['member'] == null ? null : '${raw['member']}',
      height: _asNumber(raw['height']),
    );
  }

  /// Owner-only freeze switch.
  Future<AppFlagResult> freeze({
    required Object namespaceId,
    required String address,
    List<StateOpProofInput>? proofs,
  }) =>
      _flag('appFreeze',
          namespaceId: namespaceId, address: address, proofs: proofs);

  /// Owner-only thaw of a frozen namespace.
  Future<AppFlagResult> unfreeze({
    required Object namespaceId,
    required String address,
    List<StateOpProofInput>? proofs,
  }) =>
      _flag('appUnfreeze',
          namespaceId: namespaceId, address: address, proofs: proofs);

  /// Owner-only and permanent.
  Future<AppFlagResult> retire({
    required Object namespaceId,
    required String address,
    List<StateOpProofInput>? proofs,
  }) =>
      _flag('appRetire',
          namespaceId: namespaceId, address: address, proofs: proofs);

  Future<AppFlagResult> _flag(
    String op, {
    required Object namespaceId,
    required String address,
    List<StateOpProofInput>? proofs,
  }) async {
    final raw = await _sdk.rpc<Map<String, dynamic>>(op, {
      'namespace_id': _toWireInteger(namespaceId, 'namespaceId'),
      'address': address,
      ..._proofsParams(proofs),
    });
    return AppFlagResult(
      status: '${raw['status'] ?? ''}',
      namespaceId: _asBigInt(raw['namespace_id']),
      frozen: raw['frozen'] == null ? null : raw['frozen'] == true,
      retired: raw['retired'] == null ? null : raw['retired'] == true,
      height: _asNumber(raw['height']),
    );
  }

  /// Seal an app key for a member and return `{ envelope, commitment }`.
  Future<({Uint8List envelope, String commitment})> sealGrant(
    Uint8List appKey,
    Uint8List recipientKemPublicKey,
    AppGrantBinding binding,
  ) async {
    final envelope = await sealAppGrant(appKey, recipientKemPublicKey, binding);
    return (envelope: envelope, commitment: appGrantCommitmentHex(envelope));
  }

  /// Open a grant envelope with the member's ML-KEM-768 secret key.
  Future<AppGrantOpening> openGrant(
          Uint8List recipientSecretKey, Uint8List envelope) =>
      openAppGrant(recipientSecretKey, envelope);

  /// Release the underlying HTTP/WebSocket resources.
  void close() => _sdk.close();
}

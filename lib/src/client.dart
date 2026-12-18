/// SierpinskiClient — typed JSON-RPC HTTP client mirroring
/// `sdk/ts/src/client.ts` (HTTP surface; WebSocket streaming is out of scope
/// for the initial port).
library;

import 'dart:async';
import 'dart:convert';

import 'package:http/http.dart' as http;

import 'wallet_pq.dart' show PqSignedTx;

/// Error raised when the node returns a JSON-RPC error object.
class RpcResponseError implements Exception {
  final int code;
  final String message;
  final Object? data;
  const RpcResponseError(this.code, this.message, [this.data]);
  @override
  String toString() => 'RpcResponseError($code): $message';
}

/// Error raised on a non-2xx HTTP response.
class RpcHttpError implements Exception {
  final int status;
  final String url;
  const RpcHttpError(this.status, this.url);
  @override
  String toString() => 'RpcHttpError($status): HTTP $status from node $url';
}

/// Error raised when the request cannot reach the node.
class RpcNetworkError implements Exception {
  final String message;
  final Object? cause;
  const RpcNetworkError(this.message, [this.cause]);
  @override
  String toString() => 'RpcNetworkError: $message';
}

/// Configuration for [SierpinskiClient].
class SierpinskiClientConfig {
  /// Node RPC URL, e.g. `https://rpc1.testnet.sierpinskichain.com`.
  final String nodeUrl;

  /// Fallback RPC URLs tried after the primary for retryable failures.
  final List<String> fallbackNodeUrls;

  /// Bearer token for authenticated nodes.
  final String authToken;

  /// Timeout for HTTP requests.
  final Duration timeout;

  /// Max retry rounds for retryable failures.
  final int maxRetries;

  /// Delay between retry rounds.
  final Duration retryDelay;

  /// Optional idempotency key prefix for RPC headers.
  final String idempotencyKeyPrefix;

  /// Allow retries/failover for mutating methods.
  final bool retryUnsafeMethods;

  const SierpinskiClientConfig({
    required this.nodeUrl,
    this.fallbackNodeUrls = const [],
    this.authToken = '',
    this.timeout = const Duration(seconds: 10),
    this.maxRetries = 1,
    this.retryDelay = Duration.zero,
    this.idempotencyKeyPrefix = '',
    this.retryUnsafeMethods = false,
  });
}

/// Node metadata returned by `getNodeInfo`.
class NodeInfo {
  final dynamic raw;
  const NodeInfo(this.raw);

  Map<String, dynamic> get _m =>
      raw is Map ? Map<String, dynamic>.from(raw as Map) : {};
  String get nodeId => '${_m['node_id'] ?? _m['nodeId'] ?? ''}';
  String get version => '${_m['version'] ?? ''}';
  int get blockHeight =>
      int.tryParse(
          '${_m['blockHeight'] ?? _m['height'] ?? _m['block_height'] ?? 0}') ??
      0;
  int get peers => int.tryParse('${_m['peers'] ?? _m['peer_count'] ?? 0}') ?? 0;
  bool get synced => _m['synced'] == true;
  String get chainId => '${_m['chain_id'] ?? _m['chainId'] ?? ''}';
}

/// A single balance entry from `getAddressTokenBalances`.
class TokenBalance {
  final String address;
  final String name;
  final String symbol;
  final String balance;
  final int decimals;
  const TokenBalance({
    required this.address,
    required this.name,
    required this.symbol,
    required this.balance,
    required this.decimals,
  });

  factory TokenBalance.fromJson(Map<String, dynamic> m) => TokenBalance(
        address: '${m['address'] ?? ''}',
        name: '${m['name'] ?? ''}',
        symbol: '${m['symbol'] ?? ''}',
        balance: '${m['balance'] ?? m['balance_uspc'] ?? '0'}',
        decimals: int.tryParse('${m['decimals'] ?? 6}') ?? 6,
      );
}

/// A sender/receiver transaction row.
class TxSummary {
  final String hash;
  final String from;
  final String to;
  final String amount;
  final String token;
  final int timestamp;
  final String status;
  final int finalityLevel;
  final String fee;
  const TxSummary({
    required this.hash,
    required this.from,
    required this.to,
    required this.amount,
    required this.token,
    required this.timestamp,
    required this.status,
    required this.finalityLevel,
    required this.fee,
  });

  factory TxSummary.fromJson(Map<String, dynamic> m) => TxSummary(
        hash: '${m['hash'] ?? ''}',
        from: '${m['from'] ?? ''}',
        to: '${m['to'] ?? ''}',
        amount: '${m['amount'] ?? '0'}',
        token: '${m['token'] ?? ''}',
        timestamp: int.tryParse('${m['timestamp'] ?? 0}') ?? 0,
        status: '${m['status'] ?? ''}',
        finalityLevel: int.tryParse('${m['finalityLevel'] ?? 0}') ?? 0,
        fee: '${m['fee'] ?? '0'}',
      );
}

/// A KYC soulbound token row from `kyc_list`.
class KycSbt {
  final int sbtId;
  final String type;
  final String issuer;
  final String level;
  final int expiresAt;
  const KycSbt({
    required this.sbtId,
    required this.type,
    required this.issuer,
    required this.level,
    required this.expiresAt,
  });

  factory KycSbt.fromJson(Map<String, dynamic> m) => KycSbt(
        sbtId: int.tryParse('${m['sbt_id'] ?? 0}') ?? 0,
        type: '${m['type'] ?? ''}',
        issuer: '${m['issuer'] ?? ''}',
        level: '${m['level'] ?? ''}',
        expiresAt: int.tryParse('${m['expires_at'] ?? 0}') ?? 0,
      );
}

/// Result of `sendTransaction`.
class SendTxResult {
  final String txHash;
  final String status;
  final String? reason;
  const SendTxResult({required this.txHash, required this.status, this.reason});
}

/// Positional argument error mirrors TS {@code toWireInteger} checks.
int toWireInteger(BigInt value, String field) {
  if (value.isNegative) {
    throw ArgumentError('$field must be non-negative');
  }
  final out = value.toInt();
  if (BigInt.from(out) != value) {
    throw ArgumentError('$field exceeds JSON safe integer range');
  }
  return out;
}

/// A typed JSON-RPC 2.0 client for a Sierpinski node.
class SierpinskiClient {
  final SierpinskiClientConfig _cfg;
  final List<String> _rpcUrls;
  final http.Client _http;
  int _rpcId = 0;

  SierpinskiClient(this._cfg, {http.Client? httpClient})
      : _http = httpClient ?? http.Client(),
        _rpcUrls = [
          _trimSlash(_cfg.nodeUrl),
          ..._cfg.fallbackNodeUrls
              .map(_trimSlash)
              .where((u) => u.isNotEmpty && u != _trimSlash(_cfg.nodeUrl)),
        ];

  static String _trimSlash(String u) =>
      u.endsWith('/') ? u.substring(0, u.length - 1) : u;

  // ── HTTP RPC ─────────────────────────────────────────────────────────────

  Future<T> _rpc<T>(String method, [Object? params]) async {
    final requestId = ++_rpcId;
    final body = jsonEncode({
      'jsonrpc': '2.0',
      'method': method,
      if (params != null) 'params': params,
      'id': requestId,
    });

    final headers = <String, String>{'Content-Type': 'application/json'};
    if (_cfg.authToken.isNotEmpty) {
      headers['Authorization'] = 'Bearer ${_cfg.authToken}';
    }
    if (_cfg.idempotencyKeyPrefix.isNotEmpty) {
      headers['X-Idempotency-Key'] =
          '${_cfg.idempotencyKeyPrefix}:$method:$requestId';
    }

    final retryableMethod = _cfg.retryUnsafeMethods || method.startsWith('get');
    final urls = retryableMethod ? _rpcUrls : [_rpcUrls.first];
    final maxRounds = retryableMethod ? _cfg.maxRetries : 0;

    Object? lastError;
    for (var round = 0; round <= maxRounds; round++) {
      for (final url in urls) {
        final attempt = await _rpcOnce(url, body, headers);
        if (attempt.ok) return attempt.value as T;
        if (!attempt.retryable) throw attempt.error!;
        lastError = attempt.error;
      }
      if (round < maxRounds && _cfg.retryDelay > Duration.zero) {
        await Future<void>.delayed(_cfg.retryDelay);
      }
    }
    throw RpcNetworkError(
        'RPC request exhausted retries and fallback endpoints', lastError);
  }

  Future<_Attempt> _rpcOnce(
      String rpcUrl, String body, Map<String, String> headers) async {
    http.Response res;
    try {
      res = await _http
          .post(Uri.parse('$rpcUrl/rpc'), headers: headers, body: body)
          .timeout(_cfg.timeout);
    } catch (e) {
      return _Attempt.fail(
          RpcNetworkError('Network error while calling $rpcUrl', e), true);
    }
    if (res.statusCode < 200 || res.statusCode >= 300) {
      final retryable = res.statusCode >= 500 || res.statusCode == 429;
      return _Attempt.fail(
          RpcHttpError(res.statusCode, '$rpcUrl/rpc'), retryable);
    }
    final Map<String, dynamic> json;
    try {
      json = Map<String, dynamic>.from(jsonDecode(res.body) as Map);
    } catch (e) {
      return _Attempt.fail(
          RpcNetworkError('Malformed JSON-RPC response from $rpcUrl', e),
          false);
    }
    final err = json['error'];
    if (err != null) {
      final em = Map<String, dynamic>.from(err as Map);
      return _Attempt.fail(
        RpcResponseError(
          int.tryParse('${em['code'] ?? 0}') ?? 0,
          '${em['message'] ?? 'unknown error'}',
          em['data'],
        ),
        false,
      );
    }
    return _Attempt.ok(json['result']);
  }

  // ── Public API ───────────────────────────────────────────────────────────

  /// Fetch node metadata (version, height, peers, sync status).
  Future<NodeInfo> getNodeInfo() async =>
      NodeInfo(await _rpc('getNodeInfo', {'caller_principal': 0}));

  /// Fetch block by height.
  Future<Map<String, dynamic>> getBlock(int height) async =>
      Map<String, dynamic>.from(
          await _rpc('getBlock', {'height': height, 'caller_principal': 0})
              as Map);

  /// Fetch the latest block.
  Future<Map<String, dynamic>> getLatestBlock() async =>
      Map<String, dynamic>.from(
          await _rpc('getLatestBlock', {'caller_principal': 0}) as Map);

  /// Fetch a transaction by hash.
  Future<Map<String, dynamic>> getTransaction(String txHash) async =>
      Map<String, dynamic>.from(await _rpc(
          'getTransaction', {'txHash': txHash, 'caller_principal': 0}) as Map);

  /// Balance for a `.sp` address in micro-SPC.
  Future<BigInt> getBalance(String address) async {
    final raw =
        await _rpc('getBalance', {'address': address, 'caller_principal': 0});
    return _parseBalance(raw);
  }

  /// Broadcast a signed transaction (Ed25519 or PQ envelope).
  Future<SendTxResult> sendTransaction({
    required String from,
    required String to,
    required BigInt amount,
    required BigInt nonce,
    required String signature,
    required String pubkey,
    int? sigVersion,
    int? alg,
  }) async {
    final result = await _rpc('sendTransaction', {
      'from': from,
      'to': to,
      'amount': toWireInteger(amount, 'amount'),
      'nonce': toWireInteger(nonce, 'nonce'),
      'signature': signature,
      'pubkey': pubkey,
      if (sigVersion != null) 'sig_version': sigVersion,
      if (alg != null) 'alg': alg,
    });
    final m =
        result is Map ? Map<String, dynamic>.from(result) : <String, dynamic>{};
    return SendTxResult(
      txHash: '${m['txHash'] ?? m['tx_hash'] ?? m['hash'] ?? ''}',
      status: '${m['status'] ?? ''}',
      reason: m['reason'] == null ? null : '${m['reason']}',
    );
  }

  /// Broadcast a [PqSignedTx].
  Future<SendTxResult> sendPqTransaction(PqSignedTx tx) => sendTransaction(
        from: tx.from,
        to: tx.to,
        amount: tx.amount,
        nonce: tx.nonce,
        signature: tx.signature,
        pubkey: tx.pubkey,
        sigVersion: tx.sigVersion,
        alg: tx.alg,
      );

  /// Generic JSON-RPC call for SDK extension packages.
  Future<T> rpc<T>(String method, [Object? params]) =>
      _rpc<T>(method, _withDefaultCallerPrincipal(params));

  /// Chain id as `spr:chain-<n>`.
  Future<String> chainId() async {
    final res = await _rpc('chainId', {'caller_principal': 0});
    final m = res is Map ? res : <String, dynamic>{};
    return 'spr:chain-${m['chain_id'] ?? m['chainId']}';
  }

  /// Current block height.
  Future<int> blockNumber() async => (await getNodeInfo()).blockHeight;

  /// All token balances for an address.
  Future<List<TokenBalance>> getBalances(String address) async {
    final res = await _rpc(
        'getAddressTokenBalances', {'address': address, 'caller_principal': 0});
    if (res is! List) return const [];
    return [
      for (final item in res)
        if (item is Map) TokenBalance.fromJson(Map<String, dynamic>.from(item)),
    ];
  }

  /// All transactions for an address.
  Future<List<TxSummary>> getAccountTransactions(String address) async {
    final res = await _rpc(
        'getAddressTransactions', {'address': address, 'caller_principal': 0});
    if (res is! List) return const [];
    return [
      for (final item in res)
        if (item is Map) TxSummary.fromJson(Map<String, dynamic>.from(item)),
    ];
  }

  /// Registered `.sp` names owned by an address.
  Future<List<String>> getSpNames(String address) async {
    final res =
        await _rpc('getNames', {'address': address, 'caller_principal': 0});
    final m = res is Map ? res : <String, dynamic>{};
    final names = m['names'];
    if (names is! List) return const [];
    return [for (final n in names) '$n'];
  }

  /// Resolve a `.sp` name to the address it points at, or null.
  Future<String?> resolveName(String name) async {
    final res =
        await _rpc('lookupAddress', {'address': name, 'caller_principal': 0});
    final m = res is Map ? Map<String, dynamic>.from(res) : <String, dynamic>{};
    final owner = m['owner_address'];
    if (m['found'] == true && owner != null) return '$owner';
    return null;
  }

  /// KYC soulbound tokens for an address.
  Future<List<KycSbt>> getSbts(String address) async {
    final res =
        await _rpc('kyc_list', {'address': address, 'caller_principal': 0});
    if (res is! List) return const [];
    return [
      for (final item in res)
        if (item is Map) KycSbt.fromJson(Map<String, dynamic>.from(item)),
    ];
  }

  /// Close the underlying HTTP client.
  void close() => _http.close();
}

class _Attempt {
  final bool ok;
  final Object? value;
  final Object? error;
  final bool retryable;
  const _Attempt.ok(this.value)
      : ok = true,
        error = null,
        retryable = false;
  const _Attempt.fail(this.error, this.retryable)
      : ok = false,
        value = null;
}

Object? _withDefaultCallerPrincipal(Object? params) {
  if (params is Map) {
    if (params.containsKey('caller_principal')) return params;
    return {...params, 'caller_principal': 0};
  }
  return params;
}

BigInt _parseBalance(Object? raw) {
  if (raw is! Map) return BigInt.zero;
  for (final key in ['balance', 'balance_uspc', 'uspc', 'amount']) {
    final v = raw[key];
    if (v == null) continue;
    if (v is num) return BigInt.from(v);
    if (v is String) {
      final parsed = BigInt.tryParse(v);
      if (parsed != null) return parsed;
    }
  }
  return BigInt.zero;
}

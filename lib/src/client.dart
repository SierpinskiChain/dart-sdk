/// SierpinskiClient — typed JSON-RPC HTTP client mirroring
/// `sdk/ts/src/client.ts` (HTTP surface; WebSocket streaming is out of scope
/// for the initial port).
library;

import 'dart:async';
import 'dart:convert';

import 'package:http/http.dart' as http;
import 'package:web_socket_channel/web_socket_channel.dart';

import 'types.dart';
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
  /// Node RPC URL, e.g. `https://rpc.testnet.sierpinskichain.com`.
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

  /// WebSocket URL override (default derived from [nodeUrl]: `http`→`ws` + `/ws`).
  final String? wsUrl;

  /// Auto-reconnect interval for WebSocket subscriptions.
  final Duration reconnectInterval;

  const SierpinskiClientConfig({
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

/// One row of `getPeers` — the node's live peer table.
class PeerInfo {
  final dynamic raw;
  const PeerInfo(this.raw);

  Map<String, dynamic> get _m =>
      raw is Map ? Map<String, dynamic>.from(raw as Map) : {};

  /// Peer node id (0..255).
  int get id => int.tryParse('${_m['id'] ?? 0}') ?? 0;

  /// Configured host of the peer (empty if unknown).
  String get host => '${_m['host'] ?? ''}';

  /// P2P port the peer listens on.
  int get port => int.tryParse('${_m['port'] ?? 0}') ?? 0;

  /// `"connected"` while the outbound link is up, else `"disconnected"`.
  String get status =>
      '${_m['status'] ?? (connected ? 'connected' : 'disconnected')}';

  /// The node's own socket to the peer is up.
  bool get connected => _m['connected'] == true;

  /// The peer is alive: connected, or an active roster member participating in
  /// the committed consensus. A root node holds no socket to the leaf set, so
  /// `connected` alone marked healthy leaf nodes offline. Absent on older
  /// nodes — fall back to [connected].
  bool get healthy {
    final v = _m['healthy'];
    if (v is bool) return v;
    return connected;
  }

  /// Member of the active roster (seat holder/owner, or a staked leaf set).
  bool get active => _m['active'] == true;

  /// Last advertised next-height tip from the peer (0 = none yet).
  int get tip => int.tryParse('${_m['tip'] ?? 0}') ?? 0;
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

  // WebSocket state (events + escrow events use separate sockets, like TS).
  final Map<String, Set<NodeEventHandler>> _wsHandlers = {};
  WebSocketChannel? _ws;
  StreamSubscription<dynamic>? _wsSub;
  bool _wsReady = false;
  bool _wsConnecting = false;
  Timer? _wsReconnectTimer;
  WebSocketChannel? _escrowWs;
  StreamSubscription<dynamic>? _escrowSub;
  Timer? _escrowReconnectTimer;
  final List<_EscrowSubscription> _escrowHandlers = [];

  SierpinskiClient(this._cfg, {http.Client? httpClient})
      : _http = httpClient ?? http.Client(),
        _rpcUrls = [
          _normalizeNodeUrl(_cfg.nodeUrl),
          ..._cfg.fallbackNodeUrls.map(_normalizeNodeUrl).where(
              (u) => u.isNotEmpty && u != _normalizeNodeUrl(_cfg.nodeUrl)),
        ];

  /// Normalize an RPC node URL to the base form the client appends `/rpc` to.
  ///
  /// Callers historically passed either the host (`https://rpc.testnet…`) or
  /// the endpoint (`https://rpc.testnet…/rpc`). The client posts to
  /// `$nodeUrl/rpc`, so a trailing `/rpc` would become `/rpc/rpc` (404).
  static String _normalizeNodeUrl(String u) {
    var out = u.trim();
    while (out.endsWith('/')) {
      out = out.substring(0, out.length - 1);
    }
    if (out.toLowerCase().endsWith('/rpc')) {
      out = out.substring(0, out.length - 4);
    }
    return out;
  }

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
        if (attempt.ok) {
          return attempt.value as T;
        }
        if (!attempt.retryable) {
          throw attempt.error!;
        }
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

  /// Fetch the node's live peer table: id, host, port, connected status,
  /// health and the peer's last advertised tip. Entries appear when a peer is
  /// configured or connects; a dead node flips to offline (`healthy: false`)
  /// instead of disappearing — services (explorer, gateways, monitoring) can
  /// build their node list from it instead of hardcoding endpoints.
  Future<List<PeerInfo>> getPeers() async {
    final raw = await _rpc('getPeers', {'caller_principal': 0});
    if (raw is! List) return const [];
    return raw.map((e) => PeerInfo(e)).toList(growable: false);
  }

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

  /// Max requests per `rpcBatch` POST. The node caps a batch at 1000 items
  /// and its response buffer at 128 KiB; 100 stays comfortably inside both.
  static const int _maxBatchCalls = 100;

  /// Batch many RPC calls into one round-trip via the named `rpcBatch` method
  /// (works through the Fractal `/api/rpc` edge, which allows objects only).
  /// Each item is `{result: …}` or `{error: {code, message}}`; the batch
  /// itself throws only if the transport fails. Requests longer than the
  /// per-batch cap are split across several `rpcBatch` calls; results still
  /// line up 1:1 with [requests].
  Future<List<Map<String, dynamic>>> rpcBatch(
    List<Map<String, dynamic>> requests,
  ) async {
    if (requests.isEmpty) return const [];
    final out = <Map<String, dynamic>>[];
    for (var start = 0; start < requests.length; start += _maxBatchCalls) {
      final end = (start + _maxBatchCalls) > requests.length
          ? requests.length
          : start + _maxBatchCalls;
      final slice = requests.sublist(start, end);
      out.addAll(await _rpcBatchOnce(slice));
    }
    return out;
  }

  Future<List<Map<String, dynamic>>> _rpcBatchOnce(
    List<Map<String, dynamic>> requests,
  ) async {
    final res = await _rpc<Map<String, dynamic>>('rpcBatch', {
      'requests': [
        for (var i = 0; i < requests.length; i++)
          {
            'method': requests[i]['method'],
            'params': _withDefaultCallerPrincipal(requests[i]['params']),
            'id': i + 1,
          },
      ],
    });

    final items = res['results'];
    if (items is! List) {
      // The handler answers `{"accepted":false,"error":…}` for a malformed
      // batch rather than a JSON-RPC error object.
      final err = res['error'];
      final message = err is String
          ? err
          : (err is Map
              ? '${err['message'] ?? 'rpcBatch failed'}'
              : 'rpcBatch failed');
      return [
        for (final _ in requests)
          {
            'error': {'code': -32600, 'message': message},
          },
      ];
    }

    // Align by `id`: the node answers in order, but a dropped slot must not
    // shift the rest of the batch onto the wrong requests.
    final byId = <int, Map<String, dynamic>>{};
    for (final item in items) {
      if (item is Map) {
        final m = Map<String, dynamic>.from(item);
        final id = int.tryParse('${m['id']}');
        if (id != null) byId[id] = m;
      }
    }
    return [
      for (var i = 0; i < requests.length; i++)
        if (byId[i + 1] == null)
          {
            'error': {
              'code': -32603,
              'message': 'missing batch item in rpcBatch response',
            },
          }
        else if (byId[i + 1]!.containsKey('error'))
          {'error': byId[i + 1]!['error']}
        else
          {'result': byId[i + 1]!['result']},
    ];
  }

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
    if (res is! List) {
      return const [];
    }
    return [
      for (final item in res)
        if (item is Map) TokenBalance.fromJson(Map<String, dynamic>.from(item)),
    ];
  }

  /// All transactions for an address.
  Future<List<TxSummary>> getAccountTransactions(String address) async {
    final res = await _rpc(
        'getAddressTransactions', {'address': address, 'caller_principal': 0});
    if (res is! List) {
      return const [];
    }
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
    if (names is! List) {
      return const [];
    }
    return [for (final n in names) '$n'];
  }

  /// Resolve a `.sp` name to the address it points at, or null.
  Future<String?> resolveName(String name) async {
    final res =
        await _rpc('lookupAddress', {'address': name, 'caller_principal': 0});
    final m = res is Map ? Map<String, dynamic>.from(res) : <String, dynamic>{};
    final owner = m['owner_address'];
    if (m['found'] == true && owner != null) {
      return '$owner';
    }
    return null;
  }

  /// KYC soulbound tokens for an address.
  Future<List<KycSbt>> getSbts(String address) async {
    final res =
        await _rpc('kyc_list', {'address': address, 'caller_principal': 0});
    if (res is! List) {
      return const [];
    }
    return [
      for (final item in res)
        if (item is Map) KycSbt.fromJson(Map<String, dynamic>.from(item)),
    ];
  }

  /// Like [getBalance] but returns the address echo alongside the balance.
  Future<BalanceResult> getBalanceFull(String address) async {
    final raw =
        await _rpc('getBalance', {'address': address, 'caller_principal': 0});
    final m = raw is Map ? Map<String, dynamic>.from(raw) : <String, dynamic>{};
    return BalanceResult(
      address: m['address'] is String ? '${m['address']}' : address,
      balance: _parseBalance(raw),
    );
  }

  String get _wsUrl {
    final cfg = _cfg.wsUrl;
    if (cfg != null && cfg.isNotEmpty) {
      return cfg;
    }
    return '${_normalizeNodeUrl(_cfg.nodeUrl).replaceFirst(RegExp('^http'), 'ws')}/ws';
  }

  // ── WebSocket event stream ───────────────────────────────────────────────

  /// Subscribe to real-time node events (`blocks` | `transactions`).
  /// Returns an unsubscribe function.
  UnsubscribeFn subscribe(String topic, NodeEventHandler handler) {
    final handlers = _wsHandlers.putIfAbsent(topic, () => <NodeEventHandler>{});
    handlers.add(handler);
    _ensureWs();
    return () {
      handlers.remove(handler);
    };
  }

  /// Whether the event WebSocket is currently open.
  bool get wsConnected => _wsReady;

  void _ensureWs() {
    if (_ws != null || _wsConnecting) {
      return;
    }
    _connectWs();
  }

  void _connectWs() {
    _wsConnecting = true;
    try {
      final ch = WebSocketChannel.connect(Uri.parse(_wsUrl));
      _ws = ch;
      _wsSub = ch.stream.listen(
        (dynamic frame) {
          try {
            final parsed = jsonDecode('$frame');
            if (parsed is! Map) {
              return;
            }
            final m = Map<String, dynamic>.from(parsed);
            final type = '${m['type'] ?? ''}';
            final topic = type == 'block' ? 'blocks' : 'transactions';
            final data = m['data'] is Map
                ? Map<String, dynamic>.from(m['data'] as Map)
                : <String, dynamic>{};
            final event = NodeEvent(type, data);
            for (final h in List.of(_wsHandlers[topic] ?? const {})) {
              h(event);
            }
          } catch (_) {
            // malformed frame — ignore
          }
        },
        onDone: () {
          _ws = null;
          _wsSub = null;
          _wsReady = false;
          _wsConnecting = false;
          _scheduleReconnect();
        },
        onError: (Object _) {
          _wsSub?.cancel();
          _wsSub = null;
          _ws = null;
          _wsReady = false;
          _wsConnecting = false;
          _scheduleReconnect();
        },
        cancelOnError: true,
      );
      ch.ready.then((_) {
        _wsReady = true;
        _wsConnecting = false;
        for (final topic in _wsHandlers.keys) {
          ch.sink.add(jsonEncode({'action': 'subscribe', 'topic': topic}));
        }
      }).catchError((Object _) {
        _wsConnecting = false;
      });
    } catch (_) {
      _wsConnecting = false;
      _scheduleReconnect();
    }
  }

  void _scheduleReconnect() {
    if (_wsHandlers.isEmpty) {
      return;
    }
    if (_wsReconnectTimer != null) {
      return;
    }
    _wsReconnectTimer = Timer(_cfg.reconnectInterval, () {
      _wsReconnectTimer = null;
      if (_wsHandlers.isNotEmpty) _connectWs();
    });
  }

  /// Disconnect WebSockets and cancel reconnect timers.
  void disconnect() {
    _wsReconnectTimer?.cancel();
    _wsReconnectTimer = null;
    _wsSub?.cancel();
    _wsSub = null;
    _ws?.sink.close();
    _ws = null;
    _wsReady = false;
    _wsConnecting = false;
    _escrowReconnectTimer?.cancel();
    _escrowReconnectTimer = null;
    _escrowSub?.cancel();
    _escrowSub = null;
    _escrowWs?.sink.close();
    _escrowWs = null;
    _escrowHandlers.clear();
  }

  // ── Escrow RPC wrappers ──────────────────────────────────────────────────

  Future<EscrowMutationResult> createEscrow(CreateEscrowParams params) async {
    final raw = await _rpc<Map<String, dynamic>>('createEscrow', {
      if (params.escrowId != null)
        'escrow_id': toWireInteger(params.escrowId!, 'escrow_id'),
      'mode': params.mode,
      'buyer': _toWireActor(params.buyer),
      'seller': _toWireActor(params.seller),
      if (params.arbiter != null) 'arbiter': _toWireActor(params.arbiter!),
      'amount': toWireInteger(params.amount, 'amount'),
      if (params.autoRefundAt != null)
        'auto_refund_at': toWireInteger(params.autoRefundAt!, 'auto_refund_at'),
      'caller_principal': 0,
    });
    return _mapEscrowMutationResult(raw);
  }

  Future<EscrowMutationResult> fundEscrow(EscrowActionParams params) =>
      _escrowAction('fundEscrow', params);

  Future<EscrowMutationResult> releaseEscrow(EscrowActionParams params) =>
      _escrowAction('releaseEscrow', params);

  Future<EscrowMutationResult> refundEscrow(EscrowActionParams params) =>
      _escrowAction('refundEscrow', params);

  Future<EscrowMutationResult> disputeEscrow(EscrowActionParams params) =>
      _escrowAction('disputeEscrow', params);

  Future<EscrowMutationResult> _escrowAction(
      String method, EscrowActionParams params) async {
    final raw = await _rpc<Map<String, dynamic>>(method, {
      'escrow_id': toWireInteger(params.escrowId, 'escrow_id'),
      if (params.actor != null) 'actor': _toWireActor(params.actor!),
      'caller_principal': 0,
    });
    return _mapEscrowMutationResult(raw);
  }

  Future<EscrowMutationResult> resolveDispute(
      ResolveDisputeParams params) async {
    final raw = await _rpc<Map<String, dynamic>>('resolveDispute', {
      'escrow_id': toWireInteger(params.escrowId, 'escrow_id'),
      'actor': _toWireActor(params.actor),
      'outcome': params.outcome,
      'caller_principal': 0,
    });
    return _mapEscrowMutationResult(raw);
  }

  Future<EscrowRecord> getEscrow(GetEscrowParams params) async {
    final raw = await _rpc<Map<String, dynamic>>('getEscrow', {
      'escrow_id': toWireInteger(params.escrowId, 'escrow_id'),
      if (params.now != null) 'now': toWireInteger(params.now!, 'now'),
      'caller_principal': 0,
    });
    return _mapEscrowRecord(raw);
  }

  /// Subscribe to escrow events (filtered client-side). Returns unsubscribe.
  UnsubscribeFn subscribeEscrowEvents(
      EscrowEventFilter filter, EscrowEventHandler handler) {
    final entry = _EscrowSubscription(filter, handler);
    _escrowHandlers.add(entry);
    _ensureEscrowWs();
    return () {
      _escrowHandlers.remove(entry);
      if (_escrowHandlers.isEmpty) {
        _escrowReconnectTimer?.cancel();
        _escrowReconnectTimer = null;
        _escrowSub?.cancel();
        _escrowSub = null;
        _escrowWs?.sink.close();
        _escrowWs = null;
      }
    };
  }

  void _ensureEscrowWs() {
    if (_escrowWs != null || _escrowHandlers.isEmpty) {
      return;
    }
    final ch = WebSocketChannel.connect(Uri.parse(_wsUrl));
    _escrowWs = ch;
    _escrowSub = ch.stream.listen(
      (dynamic frame) {
        try {
          final parsed = jsonDecode('$frame');
          if (parsed is! Map) {
            return;
          }
          final m = Map<String, dynamic>.from(parsed);
          if (m['event'] != 'escrow_event') {
            return;
          }
          final data = m['data'];
          if (data is! Map) {
            return;
          }
          final d = Map<String, dynamic>.from(data);
          final event = EscrowEvent(
            action: '${d['action'] ?? ''}',
            escrowId: _toBigInt(d['escrow_id']),
            status: '${d['status'] ?? 'created'}',
            buyer: _toBigInt(d['buyer']),
            seller: _toBigInt(d['seller']),
            amount: _toBigInt(d['amount']),
            timestamp: _toBigInt(d['timestamp']),
            raw: m,
          );
          for (final entry in List.of(_escrowHandlers)) {
            if (!_matchesEscrowFilter(event, entry.filter)) {
              continue;
            }
            entry.handler(event);
          }
        } catch (_) {
          // ignore malformed payload
        }
      },
      onDone: () {
        _escrowWs = null;
        _escrowSub = null;
        if (_escrowHandlers.isNotEmpty) {
          _escrowReconnectTimer?.cancel();
          _escrowReconnectTimer = Timer(_cfg.reconnectInterval, () {
            _escrowReconnectTimer = null;
            _ensureEscrowWs();
          });
        }
      },
      onError: (Object _) {
        _escrowSub?.cancel();
        _escrowSub = null;
        _escrowWs = null;
        if (_escrowHandlers.isNotEmpty) {
          _escrowReconnectTimer?.cancel();
          _escrowReconnectTimer = Timer(_cfg.reconnectInterval, () {
            _escrowReconnectTimer = null;
            _ensureEscrowWs();
          });
        }
      },
      cancelOnError: true,
    );
    ch.ready.then((_) {
      ch.sink
          .add(jsonEncode({'action': 'subscribe', 'topic': 'escrow_events'}));
    }).catchError((Object _) {});
  }

  // ── Multi-Sig ─────────────────────────────────────────────────────────────

  Future<Map<String, dynamic>> createMultisig(CreateMultisigParams params) =>
      rpc<Map<String, dynamic>>('createMultisig', {
        'signers': params.signers,
        'threshold': params.threshold,
      });

  Future<Map<String, dynamic>> getMultisigAccount(int accountId) =>
      rpc<Map<String, dynamic>>(
          'getMultisigAccount', {'account_id': accountId});

  Future<Map<String, dynamic>> getMultisigByAddress(String address) =>
      rpc<Map<String, dynamic>>('getMultisigByAddress', {'address': address});

  Future<Map<String, dynamic>> proposeMultisigTx(
          ProposeMultisigTxParams params) =>
      rpc<Map<String, dynamic>>('proposeMultisigTx', {
        'account_id': params.accountId,
        'proposal_type': params.proposalType,
        'data_b64': params.dataB64,
      });

  Future<Map<String, dynamic>> approveMultisigTx(
          ApproveMultisigTxParams params) =>
      rpc<Map<String, dynamic>>('approveMultisigTx', {
        'account_id': params.accountId,
        'tx_id': params.txId,
      });

  Future<Map<String, dynamic>> executeMultisigTx(
          ExecuteMultisigTxParams params) =>
      rpc<Map<String, dynamic>>('executeMultisigTx', {
        'account_id': params.accountId,
        'tx_id': params.txId,
      });

  Future<List<Map<String, dynamic>>> getMultisigPendingTxs(
      GetMultisigPendingTxsParams params) async {
    final res = await rpc<Object?>(
        'getMultisigPendingTxs', {'account_id': params.accountId});
    if (res is! List) {
      return const [];
    }
    return [
      for (final item in res)
        if (item is Map) Map<String, dynamic>.from(item),
    ];
  }

  Future<Map<String, dynamic>> cancelMultisigTx(
          CancelMultisigTxParams params) =>
      rpc<Map<String, dynamic>>('cancelMultisigTx', {
        'account_id': params.accountId,
        'tx_id': params.txId,
      });

  Future<Map<String, dynamic>> revokeMultisigApproval(
          RevokeMultisigApprovalParams params) =>
      rpc<Map<String, dynamic>>('revokeMultisigApproval', {
        'account_id': params.accountId,
        'tx_id': params.txId,
      });

  // ── Confidential pool ─────────────────────────────────────────────────────

  Future<Map<String, dynamic>> enableConfidential(
          EnableConfidentialParams params) =>
      rpc<Map<String, dynamic>>('enableConfidential', {
        'token': params.token,
        'from': params.from,
        'enable': params.enable ?? true,
      });

  Future<ConfidentialOpResult> shield(ShieldParams params) async {
    final raw = await rpc<Map<String, dynamic>>('shield', {
      'token': params.token,
      'from': params.from,
      'amount': '${params.amount}',
      'commitment': params.commitment,
      'dummy_commitment': params.dummyCommitment,
      'proof': params.proof,
    });
    return ConfidentialOpResult(
      status: '${raw['status'] ?? ''}',
      proofDigest:
          raw['proof_digest'] == null ? null : '${raw['proof_digest']}',
    );
  }

  Future<ConfidentialOpResult> shieldedTransfer(
      ConfidentialTransferParams params) async {
    final raw = await rpc<Map<String, dynamic>>('shieldedTransfer', {
      'token': params.token,
      'from': params.from,
      'fee': '${params.fee ?? 0}',
      'anchor': params.anchor,
      'nullifiers': params.nullifiers,
      'commitments': params.commitments,
      'proof': params.proof,
    });
    return ConfidentialOpResult(
      status: '${raw['status'] ?? ''}',
      proofDigest:
          raw['proof_digest'] == null ? null : '${raw['proof_digest']}',
    );
  }

  Future<ConfidentialOpResult> unshield(UnshieldParams params) async {
    final raw = await rpc<Map<String, dynamic>>('unshield', {
      'token': params.token,
      'from': params.from,
      'fee': '${params.fee ?? 0}',
      'anchor': params.anchor,
      'nullifiers': params.nullifiers,
      'commitments': params.commitments,
      'exit_amount': '${params.exitAmount}',
      'to': params.to,
      'proof': params.proof,
    });
    return ConfidentialOpResult(
      status: '${raw['status'] ?? ''}',
      proofDigest:
          raw['proof_digest'] == null ? null : '${raw['proof_digest']}',
    );
  }

  Future<ProofUploadResult> submitProof(String proof) async {
    final raw =
        await rpc<Map<String, dynamic>>('submitProof', {'proof': proof});
    return ProofUploadResult(
      proofDigest: '${raw['proof_digest'] ?? ''}',
      bytes: int.tryParse('${raw['bytes'] ?? 0}') ?? 0,
    );
  }

  Future<ConfidentialPoolInfo> getPoolInfo(String token) async {
    final raw =
        await rpc<Map<String, dynamic>>('getPoolInfo', {'token': token});
    return ConfidentialPoolInfo(
      enabled: raw['enabled'] == true,
      root: raw['root'] == null ? null : '${raw['root']}',
      escrow: int.tryParse('${raw['escrow'] ?? 0}') ?? 0,
      fees: int.tryParse('${raw['fees'] ?? 0}') ?? 0,
      notes: int.tryParse('${raw['notes'] ?? 0}') ?? 0,
      anchors:
          raw['anchors'] == null ? null : int.tryParse('${raw['anchors']}'),
    );
  }

  Future<PoolLeaves> getPoolLeaves(String token,
      {int from = 0, int limit = 512}) async {
    final raw = await rpc<Map<String, dynamic>>(
        'getPoolLeaves', {'token': token, 'from': from, 'limit': limit});
    final leaves = raw['leaves'];
    return PoolLeaves(
      count: int.tryParse('${raw['count'] ?? 0}') ?? 0,
      from: int.tryParse('${raw['from'] ?? from}') ?? from,
      leaves: [
        if (leaves is List)
          for (final l in leaves)
            if (l is Map)
              PoolLeaf(
                index: int.tryParse('${l['index'] ?? 0}') ?? 0,
                commitment: '${l['commitment'] ?? ''}',
              ),
      ],
    );
  }

  Future<NullifierStatus> getNullifierStatus(
      String token, String nullifier) async {
    final raw = await rpc<Map<String, dynamic>>(
        'getNullifierStatus', {'token': token, 'nullifier': nullifier});
    return NullifierStatus(spent: raw['spent'] == true);
  }

  Future<Map<String, dynamic>> submitNotes({
    required String token,
    required String commitment,
    required List<String> envelopes,
  }) =>
      rpc<Map<String, dynamic>>('submitNotes', {
        'token': token,
        'commitment': commitment,
        'envelopes': envelopes,
      });

  Future<Map<String, dynamic>> submitProduct({
    String? from,
    required Object productId,
    required List<Map<String, Object?>> legs,
  }) =>
      rpc<Map<String, dynamic>>('submitProduct', {
        if (from != null) 'from': from,
        'product_id': productId,
        'legs': legs,
      });

  Future<Map<String, dynamic>> getProduct(String digest) =>
      rpc<Map<String, dynamic>>('getProduct', {'digest': digest});

  Future<Map<String, dynamic>> getNoteCiphertext(String commitment) =>
      rpc<Map<String, dynamic>>(
          'getNoteCiphertext', {'commitment': commitment});

  Future<Map<String, dynamic>> getNoteCiphertexts(List<String> commitments) =>
      rpc<Map<String, dynamic>>(
          'getNoteCiphertext', {'commitments': commitments});

  /// Close the underlying HTTP client and disconnect WebSockets.
  void close() {
    disconnect();
    _http.close();
  }
}

class _EscrowSubscription {
  final EscrowEventFilter filter;
  final EscrowEventHandler handler;
  const _EscrowSubscription(this.filter, this.handler);
}

String _toWireActor(Object value) =>
    value is BigInt ? value.toString() : '$value';

BigInt _toBigInt(Object? value) {
  if (value is BigInt) {
    return value;
  }
  if (value is num) {
    return BigInt.from(value.truncate());
  }
  if (value is String) {
    return BigInt.tryParse(value) ?? BigInt.zero;
  }
  return BigInt.zero;
}

bool _toBoolean(Object? value) => value == true || value == 'true';

EscrowMutationResult _mapEscrowMutationResult(Map<String, dynamic> raw) {
  return EscrowMutationResult(
    accepted: _toBoolean(raw['accepted']),
    escrowId: _toBigInt(raw['escrow_id']),
    status: '${raw['status'] ?? 'created'}',
    settled: raw.containsKey('settled') ? _toBoolean(raw['settled']) : null,
    outcome: raw['outcome'] == null ? null : '${raw['outcome']}',
  );
}

EscrowRecord _mapEscrowRecord(Map<String, dynamic> raw) {
  return EscrowRecord(
    accepted: _toBoolean(raw['accepted']),
    escrowId: _toBigInt(raw['escrow_id']),
    mode: '${raw['mode'] ?? '2of2'}',
    status: '${raw['status'] ?? 'created'}',
    buyer: _toBigInt(raw['buyer']),
    seller: _toBigInt(raw['seller']),
    arbiter: _toBigInt(raw['arbiter']),
    amount: _toBigInt(raw['amount']),
    createdAt: _toBigInt(raw['created_at']),
    autoRefundAt: _toBigInt(raw['auto_refund_at']),
    fundedAt: _toBigInt(raw['funded_at']),
    closedAt: _toBigInt(raw['closed_at']),
    settlement: '${raw['settlement'] ?? 'none'}',
  );
}

bool _matchesEscrowFilter(EscrowEvent event, EscrowEventFilter filter) {
  if (filter.action != null && filter.action != event.action) {
    return false;
  }
  if (filter.escrowId != null && filter.escrowId != event.escrowId) {
    return false;
  }
  if (filter.status != null && filter.status != event.status) {
    return false;
  }
  return true;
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
    if (params.containsKey('caller_principal')) {
      return params;
    }
    return {...params, 'caller_principal': 0};
  }
  return params;
}

BigInt _parseBalance(Object? raw) {
  if (raw is! Map) {
    return BigInt.zero;
  }
  for (final key in ['balance', 'balance_uspc', 'uspc', 'amount']) {
    final v = raw[key];
    if (v == null) {
      continue;
    }
    if (v is num) {
      return BigInt.from(v);
    }
    if (v is String) {
      final parsed = BigInt.tryParse(v);
      if (parsed != null) return parsed;
    }
  }
  return BigInt.zero;
}

/// TriWallet connector — dApp wallet integration (mirrors
/// `sdk/ts/src/triwallet.ts`).
///
/// This library is **transport-agnostic**: it holds the protocol (request /
/// response shapes, URL building, result normalization, address aliases) and a
/// [TriWalletConnector] that takes a `send` callback implementing the actual
/// transport (a browser popup on web, a WebView on Flutter, a deep link, …).
///
/// A ready-made web transport lives in `triwallet_web.dart` (exported on web
/// builds via the conditional export in the umbrella library).
library;

import 'dart:convert';

/// Default TriWallet wallet URL.
const String triWalletUrl = 'https://triwallet.org';

/// `postMessage` payload type used by TriWallet responses.
const String spcResponseType = 'SPC_RESPONSE';

/// Path on the TriWallet host where dApp requests are handled.
const String triWalletConnectPath = '/dapp/connect';

/// How long a request waits for a wallet response before timing out.
const Duration triWalletRequestTimeout = Duration(minutes: 5);

/// dApp ↔ TriWallet request methods.
abstract final class DappMethod {
  static const String requestAccounts = 'spc_requestAccounts';
  static const String sendTransaction = 'spc_sendTransaction';
  static const String signMessage = 'spc_signMessage';
  static const String signTypedData = 'spc_signTypedData';
  static const String hasSbt = 'spc_hasSbt';
  static const String getBalance = 'spc_getBalance';
  static const String resolveName = 'spc_resolveName';
  static const String createDid = 'spc_createDid';
  static const String getAccountKind = 'spc_getAccountKind';
  static const String openMpcSession = 'spc_openMpcSession';
}

/// A request from the dApp to the wallet.
class DappRequest {
  final String id;
  final String method;
  final List<Object?> params;
  final String origin;

  const DappRequest({
    required this.id,
    required this.method,
    required this.params,
    required this.origin,
  });

  Map<String, Object?> toJson() => {
        'id': id,
        'method': method,
        'params': params,
        'origin': origin,
      };
}

/// A wallet response, as carried in `SPC_RESPONSE` messages or `spc_response`.
class DappResponse {
  final String id;
  final Object? result;
  final String? errorMessage;
  final int? errorCode;

  const DappResponse(
      {required this.id, this.result, this.errorMessage, this.errorCode});

  bool get hasError => errorMessage != null || errorCode != null;
}

/// Transfer parameters for `spc_sendTransaction`.
class TxParams {
  final String from;
  final String to;
  final String amount;
  final String? token;
  final String? memo;
  final int? finalityLevel;

  const TxParams({
    required this.from,
    required this.to,
    required this.amount,
    this.token,
    this.memo,
    this.finalityLevel,
  });

  Map<String, Object?> toJson() => {
        'from': from,
        'to': to,
        'amount': amount,
        if (token != null) 'token': token,
        if (memo != null) 'memo': memo,
        if (finalityLevel != null) 'finalityLevel': finalityLevel,
      };
}

/// A per-account detail row in a connect result.
class TriWalletAccount {
  final String address;
  final String? legacyAddress;
  final String? pubkey;
  final String? spName;

  const TriWalletAccount({
    required this.address,
    this.legacyAddress,
    this.pubkey,
    this.spName,
  });
}

/// TriWallet's post-quantum binding for a v3 account.
class TriWalletPqBinding {
  final String? address;
  final int? alg;
  final String? pqPubkey;
  final String? pqSignature;

  const TriWalletPqBinding(
      {this.address, this.alg, this.pqPubkey, this.pqSignature});

  bool get isEmpty =>
      address == null && alg == null && pqPubkey == null && pqSignature == null;

  @override
  bool operator ==(Object other) =>
      other is TriWalletPqBinding &&
      other.address == address &&
      other.alg == alg &&
      other.pqPubkey == pqPubkey &&
      other.pqSignature == pqSignature;

  @override
  int get hashCode => Object.hash(address, alg, pqPubkey, pqSignature);

  @override
  String toString() =>
      'TriWalletPqBinding(address: $address, alg: $alg, pqPubkey: $pqPubkey, pqSignature: $pqSignature)';
}

/// A normalized `spc_requestAccounts` result.
class TriWalletConnectResult {
  final List<String> accounts;
  final List<TriWalletAccount>? accountsDetailed;
  final List<String>? legacyAccounts;
  final Map<String, String>? migratedFrom;
  final String? signature;
  final String? pubkey;
  final TriWalletPqBinding? pq;

  const TriWalletConnectResult({
    required this.accounts,
    this.accountsDetailed,
    this.legacyAccounts,
    this.migratedFrom,
    this.signature,
    this.pubkey,
    this.pq,
  });
}

/// A normalized `spc_signMessage` result.
class TriWalletSignResult {
  final String signature;
  final String pubkey;
  final TriWalletPqBinding? pq;

  const TriWalletSignResult(
      {required this.signature, required this.pubkey, this.pq});
}

/// A normalized `spc_sendTransaction` result.
class TriWalletSendResult {
  final String hash;
  final String? from;

  const TriWalletSendResult({required this.hash, this.from});
}

/// The outcome of a redirect-flow request after returning to the dApp.
class WalletRedirectResult {
  final String method;
  final Object? result;
  final String? message;
  final String? error;

  const WalletRedirectResult(
      {required this.method, this.result, this.message, this.error});
}

/// Sends one [DappRequest] to TriWallet and resolves with the raw response
/// result (or throws on rejection/timeout). Implement this for your transport.
typedef TriWalletTransport = Future<Object?> Function(DappRequest request);

/// Generates a unique request id (`spc_<timestamp>_<random>`).
String newDappRequestId() {
  final now = DateTime.now().millisecondsSinceEpoch;
  final rnd =
      (DateTime.now().microsecondsSinceEpoch ^ (now << 8)).toRadixString(36);
  return 'spc_${now}_${rnd.substring(rnd.length > 8 ? rnd.length - 8 : 0)}';
}

/// Build the popup URL used by the browser transport:
/// `<walletUrl>/dapp/connect?spc_request=<percent-encoded JSON>`.
String buildConnectUrl({
  required String walletUrl,
  required DappRequest request,
  String? redirectUri,
}) {
  final base = walletUrl.endsWith('/')
      ? walletUrl.substring(0, walletUrl.length - 1)
      : walletUrl;
  // Double-encoded to match `ts/sdk/src/triwallet.ts` (URLSearchParams over
  // `encodeURIComponent(JSON.stringify(request))`); TriWallet decodes once then
  // `decodeURIComponent` + `JSON.parse`.
  final payload =
      Uri.encodeComponent(Uri.encodeComponent(jsonEncode(request.toJson())));
  final q = StringBuffer('$base$triWalletConnectPath?spc_request=$payload');
  if (redirectUri != null) {
    q.write('&redirect_uri=${Uri.encodeComponent(redirectUri)}');
  }
  return q.toString();
}

/// Build the redirect-flow URL (same as [buildConnectUrl] with a return URI).
String buildRedirectUrl({
  required String walletUrl,
  required DappRequest request,
  required String redirectUri,
}) =>
    buildConnectUrl(
        walletUrl: walletUrl, request: request, redirectUri: redirectUri);

// ── Result parsers ──────────────────────────────────────────────────────────

Map<String, Object?>? _asObject(Object? v) {
  if (v is Map) return v.map((k, val) => MapEntry('$k', val));
  return null;
}

bool _isString(Object? v) => v is String && v.isNotEmpty;

TriWalletPqBinding? normalizePqBinding(Object? raw) {
  final obj = _asObject(raw);
  if (obj == null) return null;
  final b = TriWalletPqBinding(
    address: _isString(obj['address']) ? obj['address'] as String : null,
    alg: obj['alg'] is int ? obj['alg'] as int : null,
    pqPubkey: _isString(obj['pqPubkey']) ? obj['pqPubkey'] as String : null,
    pqSignature:
        _isString(obj['pqSignature']) ? obj['pqSignature'] as String : null,
  );
  return b.isEmpty ? null : b;
}

/// Normalize every shape `spc_requestAccounts` has returned over time: a bare
/// string array, `{ accounts }`, or the current object with aliases.
TriWalletConnectResult normalizeConnectResult(Object? raw) {
  if (raw is List) {
    return TriWalletConnectResult(
      accounts: [
        for (final a in raw)
          if (_isString(a)) a as String
      ],
    );
  }
  Object? parsed = raw;
  if (raw is String) {
    try {
      parsed = jsonDecode(raw);
    } catch (_) {
      return const TriWalletConnectResult(accounts: []);
    }
  }
  final obj = _asObject(parsed);
  if (obj == null) return const TriWalletConnectResult(accounts: []);

  final accounts = obj['accounts'] is List
      ? [
          for (final a in obj['accounts'] as List)
            if (_isString(a)) a as String
        ]
      : <String>[];

  final legacyAccounts = obj['legacyAccounts'] is List
      ? [
          for (final a in obj['legacyAccounts'] as List)
            if (_isString(a)) a as String
        ]
      : null;

  Map<String, String>? migratedFrom;
  final mf = _asObject(obj['migratedFrom']);
  if (mf != null) {
    final m = <String, String>{};
    mf.forEach((k, v) {
      if (_isString(v)) m[k] = v as String;
    });
    migratedFrom = m;
  }

  List<TriWalletAccount>? accountsDetailed;
  if (obj['accountsDetailed'] is List) {
    accountsDetailed = [];
    for (final a in obj['accountsDetailed'] as List) {
      final ao = _asObject(a);
      if (ao == null || !_isString(ao['address'])) continue;
      accountsDetailed.add(TriWalletAccount(
        address: ao['address'] as String,
        legacyAddress: _isString(ao['legacyAddress'])
            ? ao['legacyAddress'] as String
            : null,
        pubkey: _isString(ao['pubkey']) ? ao['pubkey'] as String : null,
        spName: _isString(ao['spName']) ? ao['spName'] as String : null,
      ));
    }
  }

  return TriWalletConnectResult(
    accounts: accounts,
    accountsDetailed: accountsDetailed,
    legacyAccounts: legacyAccounts,
    migratedFrom: migratedFrom,
    signature: _isString(obj['signature']) ? obj['signature'] as String : null,
    pubkey: _isString(obj['pubkey']) ? obj['pubkey'] as String : null,
    pq: normalizePqBinding(obj['pq']),
  );
}

/// Normalize a TriWallet `spc_signMessage` response. TriWallet returns it as a
/// JSON-encoded string `{"signature":"0x…","pubkey":"0x…"}` (older versions
/// returned the signature string directly).
TriWalletSignResult parseSignResult(Object? raw) {
  if (raw is String) {
    try {
      final parsed = _asObject(jsonDecode(raw));
      if (parsed == null) {
        return TriWalletSignResult(signature: raw, pubkey: '');
      }
      return TriWalletSignResult(
        signature:
            parsed['signature'] is String ? parsed['signature'] as String : raw,
        pubkey: parsed['pubkey'] is String ? parsed['pubkey'] as String : '',
        pq: normalizePqBinding(parsed['pq']),
      );
    } catch (_) {
      return TriWalletSignResult(signature: raw, pubkey: '');
    }
  }
  final obj = _asObject(raw);
  return TriWalletSignResult(
    signature: obj?['signature'] is String ? obj!['signature'] as String : '',
    pubkey: obj?['pubkey'] is String ? obj!['pubkey'] as String : '',
    pq: normalizePqBinding(obj?['pq']),
  );
}

/// Normalize an `spc_sendTransaction` result (`{ hash, from }` or a bare hash).
TriWalletSendResult parseSendResult(Object? raw) {
  if (raw is String) return TriWalletSendResult(hash: raw);
  final obj = _asObject(raw);
  return TriWalletSendResult(
    hash: _isString(obj?['hash']) ? obj!['hash'] as String : '',
    from: _isString(obj?['from']) ? obj!['from'] as String : null,
  );
}

/// v1 → v2 alias map from a connect result (to keep an existing session valid
/// after the user upgrades in TriWallet).
Map<String, String> addressAliasMap(TriWalletConnectResult result) {
  final map = <String, String>{...?result.migratedFrom};
  for (final account in result.accountsDetailed ?? const <TriWalletAccount>[]) {
    final legacy = account.legacyAddress;
    if (legacy != null && legacy.isNotEmpty) map[legacy] = account.address;
  }
  return map;
}

/// Resolve an address stored by the dApp to the wallet's current address.
/// Returns null when the account is not part of this connection.
String? resolveConnectedAddress(
    TriWalletConnectResult result, String storedAddress) {
  if (storedAddress.isEmpty) return null;
  final map = addressAliasMap(result);
  final candidates = <String>{
    storedAddress,
    if (map[storedAddress] != null) map[storedAddress]!
  };
  for (final a in result.accounts) {
    if (candidates.contains(a)) return a;
  }
  return null;
}

/// Parse a `spc_response` query value plus the stored method/message into a
/// [WalletRedirectResult]. This is the transport-independent part of the
/// redirect flow (see `consumeWalletRedirect` on web).
WalletRedirectResult? parseRedirectResponse({
  required String? spcResponse,
  required String? method,
  String? message,
}) {
  if (spcResponse == null || spcResponse.isEmpty) return null;
  if (method == null || method.isEmpty) return null;

  Object? decoded;
  try {
    decoded = jsonDecode(Uri.decodeComponent(spcResponse));
  } catch (_) {
    return WalletRedirectResult(
        method: method, error: 'Invalid wallet response');
  }
  final obj = _asObject(decoded);
  if (obj == null) {
    return WalletRedirectResult(
        method: method, error: 'Invalid wallet response');
  }
  final err = _asObject(obj['error']);
  if (err != null) {
    return WalletRedirectResult(
      method: method,
      error: (err['message'] is String && (err['message'] as String).isNotEmpty)
          ? err['message'] as String
          : 'Wallet request rejected',
    );
  }
  return WalletRedirectResult(
      method: method, result: obj['result'], message: message);
}

// ── Connector ──────────────────────────────────────────────────────────────

/// High-level TriWallet connector over a [TriWalletTransport]. Mirrors
/// `TriWalletProvider` / the `*TriWallet` helpers in the TypeScript SDK.
class TriWalletConnector {
  final String walletUrl;
  final String origin;
  final TriWalletTransport _send;
  List<String> _accounts = const [];

  TriWalletConnector({
    required TriWalletTransport transport,
    this.walletUrl = triWalletUrl,
    this.origin = '',
  }) : _send = transport;

  /// Accounts from the last [connect].
  List<String> get accounts => _accounts;

  DappRequest _request(String method, List<Object?> params) => DappRequest(
        id: newDappRequestId(),
        method: method,
        params: params,
        origin: origin,
      );

  /// Request accounts (optional challenge for a signed binding).
  Future<TriWalletConnectResult> connect({String? challenge}) async {
    final raw = await _send(_request(
      DappMethod.requestAccounts,
      challenge == null ? const [] : ['', challenge],
    ));
    final result = normalizeConnectResult(raw);
    _accounts = result.accounts;
    return result;
  }

  /// Ask the wallet to sign [message]; returns the raw signature result.
  Future<TriWalletSignResult> signMessage(String message) async =>
      parseSignResult(await _send(_request(DappMethod.signMessage, [message])));

  /// Ask the wallet to submit a transfer.
  Future<TriWalletSendResult> sendTransaction(TxParams params) async =>
      parseSendResult(
          await _send(_request(DappMethod.sendTransaction, [params.toJson()])));

  Future<String> signTypedData(Object? data) async =>
      '${await _send(_request(DappMethod.signTypedData, [data]))}';

  Future<bool> hasSbt(String address, String tokenType) async =>
      (await _send(_request(DappMethod.hasSbt, [address, tokenType]))) == true;

  Future<String> resolveSpName(String name) async =>
      '${await _send(_request(DappMethod.resolveName, [name]))}';

  Future<String> createDid(String address) async =>
      '${await _send(_request(DappMethod.createDid, [address]))}';

  /// How the wallet controls [address]: single key or a threshold group.
  Future<Object?> getAccountKind(String address) =>
      _send(_request(DappMethod.getAccountKind, [address]));

  /// Ask the wallet to open an MPC session. Returns the non-secret session
  /// summary (never the token).
  Future<Object?> openMpcSession(
          {String? account, bool? autoApprove, String? stepUp}) =>
      _send(_request(DappMethod.openMpcSession, [
        {
          if (account != null) 'account': account,
          if (autoApprove != null) 'autoApprove': autoApprove,
          if (stepUp != null) 'stepUp': stepUp,
        }
      ]));
}

/// Parse a wallet `SPC_RESPONSE` message payload (for custom transports).
DappResponse parseDappResponse(Map<dynamic, dynamic> raw) {
  final id = '${raw['id'] ?? ''}';
  final error = raw['error'];
  if (error is Map) {
    return DappResponse(
      id: id,
      errorMessage: '${error['message'] ?? 'Request rejected'}',
      errorCode: error['code'] is num ? (error['code'] as num).toInt() : null,
    );
  }
  return DappResponse(id: id, result: raw['result']);
}

/// Encode a value to a JSON string (helper for custom transports).
String encodeDappJson(Object? value) => jsonEncode(value);

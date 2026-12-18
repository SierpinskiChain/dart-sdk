/// Browser transport for the TriWallet connector (web only).
///
/// Mirrors the popup + redirect flows of `sdk/ts/src/triwallet.ts`:
///  - popup: `window.open(<walletUrl>/dapp/connect?spc_request=…)`, listen for
///    `postMessage` frames with `type == "SPC_RESPONSE"`, timeout + popup-closed
///    detection;
///  - redirect: navigate to TriWallet, come back with `spc_response` in the URL.
///
/// Imported via the conditional export in the umbrella library; on non-web
/// platforms `triwallet_transport_stub.dart` is used instead.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:js_interop';

import 'package:web/web.dart' as web;

import 'triwallet.dart';

const String _redirectMethodKey = 'spc_wallet_method';
const String _redirectMessageKey = 'spc_wallet_message';
const int _popupWidth = 420;
const int _popupHeight = 680;

final Map<String, Completer<Object?>> _pending = {};

bool _listening = false;

void _ensureListener() {
  if (_listening) return;
  _listening = true;
  // `window.onMessage` is a Stream<MessageEvent>; listen once and route frames.
  web.window.onMessage.listen(_onMessageEvent);
  _drainSessionStorage();
}

void _onMessageEvent(web.MessageEvent event) {
  final data = event.data.dartify();
  final map = data is Map ? data : null;
  if (map == null) return;
  if (map['type'] != spcResponseType) return;
  _settle(map);
}

/// Resolve/reject a pending request from a map payload {id, result?, error?}.
void _settle(Map map) {
  final id = map['id'];
  if (id is! String) return;
  final completer = _pending.remove(id);
  if (completer == null) return;
  final error = map['error'];
  if (error is Map) {
    final msg = error['message'];
    completer.completeError(
      TriWalletException(
          msg is String && msg.isNotEmpty ? msg : 'Request rejected'),
    );
    return;
  }
  completer.complete(map['result']);
}

/// Safari PWA fallback: TriWallet may deliver a response via a
/// `spc_response_<id>` sessionStorage entry instead of postMessage.
void _drainSessionStorage() {
  final store = web.window.sessionStorage;
  final keys = <String>[];
  for (var i = 0; i < store.length; i++) {
    final k = store.key(i);
    if (k != null && k.startsWith('spc_response_')) keys.add(k);
  }
  for (final key in keys) {
    final raw = store.getItem(key);
    store.removeItem(key);
    if (raw == null) continue;
    try {
      final decoded = jsonDecode(raw);
      if (decoded is Map) _settle(decoded);
    } catch (_) {
      // skip malformed entries
    }
  }
}

/// An error returned by TriWallet (rejection, timeout, popup closed, …).
class TriWalletException implements Exception {
  final String message;
  const TriWalletException(this.message);
  @override
  String toString() => 'TriWalletException: $message';
}

/// Open TriWallet in a popup and return its raw result for [request].
Future<Object?> _popupTransport(DappRequest request,
    {String? walletUrl}) async {
  _ensureListener();
  final url = buildConnectUrl(
    walletUrl: walletUrl ?? triWalletUrl,
    request: request,
  );
  final w =
      web.window.screenX + ((web.window.outerWidth - _popupWidth) / 2).round();
  final t = web.window.screenY +
      ((web.window.outerHeight - _popupHeight) / 2).round();
  final features =
      'width=$_popupWidth,height=$_popupHeight,left=$w,top=$t,popup=1';

  final popup = web.window.open(url, 'TriWallet', features);
  if (popup == null) {
    throw const TriWalletException(
      'Popup blocked. Please allow popups to connect your wallet.',
    );
  }

  final completer = Completer<Object?>();
  _pending[request.id] = completer;

  final timeout = Timer(triWalletRequestTimeout, () {
    if (_pending.remove(request.id) != null) {
      if (!completer.isCompleted) {
        completer.completeError(
          const TriWalletException('TriWallet request timed out'),
        );
      }
    }
  });

  // Reject when the popup is closed before answering.
  final watcher = Timer.periodic(const Duration(milliseconds: 500), (timer) {
    if (!_pending.containsKey(request.id)) {
      timer.cancel();
      return;
    }
    if (!popup.closed) return;
    timer.cancel();
    _pending.remove(request.id);
    if (!completer.isCompleted) {
      completer.completeError(
        const TriWalletException('TriWallet was closed before responding'),
      );
    }
  });

  try {
    return await completer.future;
  } finally {
    timeout.cancel();
    watcher.cancel();
    _pending.remove(request.id);
  }
}

/// The default web [TriWalletTransport] — opens a TriWallet popup.
TriWalletTransport triWalletPopupTransport({String walletUrl = triWalletUrl}) {
  return (DappRequest request) =>
      _popupTransport(request, walletUrl: walletUrl);
}

/// A web [TriWalletConnector] wired to the popup transport.
TriWalletConnector createWebTriWalletConnector(
    {String walletUrl = triWalletUrl}) {
  return TriWalletConnector(
    transport: triWalletPopupTransport(walletUrl: walletUrl),
    walletUrl: walletUrl,
    origin: _origin(),
  );
}

String _origin() => web.window.location.origin;

// ── Redirect flow ───────────────────────────────────────────────────────────

/// True when running as an installed PWA (display-mode standalone).
bool isStandalonePwa() {
  final mq = web.window.matchMedia('(display-mode: standalone)');
  final standalone = (_StandaloneNavigator(web.window.navigator)).standalone;
  return mq.matches || standalone == true;
}

/// True when the popup flow should be avoided: a standalone PWA on Safari
/// (which drops `window.opener`).
bool shouldUseRedirectFlow() {
  if (!isStandalonePwa()) return false;
  final ua = web.window.navigator.userAgent;
  final safari = RegExp('safari', caseSensitive: false).hasMatch(ua);
  final chromeLike =
      RegExp('chrome|chromium|crios|edg', caseSensitive: false).hasMatch(ua);
  return safari && !chromeLike;
}

/// Current URL with any stale `spc_response` param removed.
String _currentRedirectUri() {
  final loc = web.window.location;
  final uri = Uri.parse(loc.href);
  final params = Map<String, String>.from(uri.queryParameters)
    ..remove('spc_response');
  return uri
      .replace(queryParameters: params.isEmpty ? null : params)
      .toString();
}

/// Navigate the current page to TriWallet with a redirect back. The method and
/// (for signing) the message are kept in sessionStorage for
/// [consumeWalletRedirect].
void redirectRequest({
  required String method,
  List<Object?> params = const [],
  String walletUrl = triWalletUrl,
  String? returnUri,
  String? message,
}) {
  final store = web.window.sessionStorage;
  store.setItem(_redirectMethodKey, method);
  if (message != null) {
    store.setItem(_redirectMessageKey, message);
  } else {
    store.removeItem(_redirectMessageKey);
  }
  final request = DappRequest(
    id: newDappRequestId(),
    method: method,
    params: params,
    origin: _origin(),
  );
  final url = buildRedirectUrl(
    walletUrl: walletUrl,
    request: request,
    redirectUri: returnUri ?? _currentRedirectUri(),
  );
  web.window.location.href = url;
}

/// Navigate to TriWallet to request accounts, returning via redirect.
void redirectConnect({String walletUrl = triWalletUrl}) =>
    redirectRequest(method: DappMethod.requestAccounts, walletUrl: walletUrl);

/// Navigate to TriWallet to sign [message], returning via redirect.
void redirectSignMessage(String message, {String walletUrl = triWalletUrl}) =>
    redirectRequest(
      method: DappMethod.signMessage,
      params: [message],
      walletUrl: walletUrl,
      message: message,
    );

/// Navigate to TriWallet to send a transaction, returning via redirect.
void redirectSendTransaction(TxParams params,
        {String walletUrl = triWalletUrl}) =>
    redirectRequest(
      method: DappMethod.sendTransaction,
      params: [params.toJson()],
      walletUrl: walletUrl,
    );

/// Read a `spc_response` from the URL after returning from TriWallet, then
/// clear the URL and sessionStorage. Returns null when there is nothing to do.
WalletRedirectResult? consumeWalletRedirect() {
  final loc = web.window.location;
  final search = loc.search;
  if (search.isEmpty) return null;
  final params = Uri.parse('http://x$search').queryParameters;
  final spcResponse = params['spc_response'];
  if (spcResponse == null) return null;

  final store = web.window.sessionStorage;
  final method = store.getItem(_redirectMethodKey);
  final message = store.getItem(_redirectMessageKey);

  // Clean the URL and sessionStorage before resuming.
  final cleaned = Map<String, String>.from(params)..remove('spc_response');
  final qs = cleaned.isEmpty
      ? ''
      : '?${cleaned.entries.map((e) => '${Uri.encodeComponent(e.key)}=${Uri.encodeComponent(e.value)}').join('&')}';
  web.window.history.replaceState(null, '', '${loc.pathname}$qs');
  store.removeItem(_redirectMethodKey);
  store.removeItem(_redirectMessageKey);

  if (method == null) return null;
  return parseRedirectResponse(
    spcResponse: spcResponse,
    method: method,
    message: message,
  );
}

/// Re-export the JSON helpers the web transport needs are already in scope.

/// Safari's non-standard `navigator.standalone` flag (true for a home-screen PWA).
extension type _StandaloneNavigator(web.Navigator _) implements JSObject {
  external JSBoolean? get standalone;
}

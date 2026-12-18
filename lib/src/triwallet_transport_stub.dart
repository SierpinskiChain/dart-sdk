/// Non-web triwallet transport stub.
///
/// The browser popup / redirect transport is only available on web. On other
/// platforms (Flutter mobile/desktop, VM) build a [TriWalletConnector] with
/// your own [TriWalletTransport] — e.g. open the TriWallet connect URL in a
/// WebView and resolve with the wallet's response.
library;

import 'triwallet.dart';

/// Always throws on non-web platforms; pass a custom transport instead.
TriWalletTransport triWalletPopupTransport({String walletUrl = triWalletUrl}) {
  return (DappRequest request) async {
    throw UnsupportedError(
      'The TriWallet popup transport is only available on web. '
      'Construct TriWalletConnector(transport: ...) with your own transport '
      '(WebView, deep link, …).',
    );
  };
}

/// Build a connector wired to the popup transport (throws on first call here).
TriWalletConnector createWebTriWalletConnector(
        {String walletUrl = triWalletUrl}) =>
    TriWalletConnector(
      transport: triWalletPopupTransport(walletUrl: walletUrl),
      walletUrl: walletUrl,
    );

/// Always false on non-web platforms.
bool isStandalonePwa() => false;

/// Always false on non-web platforms.
bool shouldUseRedirectFlow() => false;

/// Not available on non-web platforms.
void redirectRequest({
  required String method,
  List<Object?> params = const [],
  String walletUrl = triWalletUrl,
  String? returnUri,
  String? message,
}) {
  throw UnsupportedError(
      'The TriWallet redirect flow is only available on web.');
}

/// Not available on non-web platforms.
void redirectConnect({String walletUrl = triWalletUrl}) =>
    throw UnsupportedError(
        'The TriWallet redirect flow is only available on web.');

/// Not available on non-web platforms.
void redirectSignMessage(String message, {String walletUrl = triWalletUrl}) =>
    throw UnsupportedError(
        'The TriWallet redirect flow is only available on web.');

/// Not available on non-web platforms.
void redirectSendTransaction(TxParams params,
        {String walletUrl = triWalletUrl}) =>
    throw UnsupportedError(
        'The TriWallet redirect flow is only available on web.');

/// Not available on non-web platforms.
WalletRedirectResult? consumeWalletRedirect() => throw UnsupportedError(
    'The TriWallet redirect flow is only available on web.');

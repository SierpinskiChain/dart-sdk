/// WebAuthn PRF helpers — non-web stub. On the web the conditional export
/// swaps in `mpc_webauthn_web.dart`.
library;

import 'dart:typed_data';

import 'mpc_webauthn.dart';

/// Whether WebAuthn is available (always false off the web).
bool isWebAuthnAvailable() => false;

/// Whether a built-in platform authenticator exists (always false off the web).
Future<bool> isPlatformAuthenticatorAvailable() async => false;

/// Create a passkey that supports the PRF extension (not supported off the web).
Future<PrfCredential> createPrfCredential(PrfCredentialOptions opts) async {
  throw UnsupportedError('WebAuthn is not available in this environment');
}

/// Evaluate the PRF for an existing credential (not supported off the web).
Future<Uint8List> getPrfOutput(
  Uint8List credentialId,
  Uint8List salt, {
  String? rpId,
}) async {
  throw UnsupportedError('WebAuthn is not available in this environment');
}

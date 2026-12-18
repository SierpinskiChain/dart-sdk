/// WebAuthn PRF helpers — web implementation (`dart:js_interop` + `package:web`).
///
/// A passkey's PRF extension yields a secret output that derives the key which
/// wraps the client share `D1`. Calls fail closed with a typed `MpcError` when
/// WebAuthn or the PRF extension is unavailable.
library;

import 'dart:js_interop';
import 'dart:js_interop_unsafe';
import 'dart:typed_data';

import 'package:web/web.dart' as web;

import 'mpc_bytes.dart';
import 'mpc_types.dart';
import 'mpc_webauthn.dart';

/// Whether the browser exposes WebAuthn credential management.
bool isWebAuthnAvailable() {
  try {
    final credentials = globalContext
        .getProperty<JSObject?>('navigator'.toJS)
        ?.getProperty<JSObject?>('credentials'.toJS);
    return credentials != null;
  } catch (_) {
    return false;
  }
}

/// Whether a built-in platform authenticator (Touch ID / Windows Hello) exists.
Future<bool> isPlatformAuthenticatorAvailable() async {
  try {
    final available = await web.PublicKeyCredential
            .isUserVerifyingPlatformAuthenticatorAvailable()
        .toDart;
    return available.toDart;
  } catch (_) {
    return false;
  }
}

/// Create a passkey that supports the PRF extension and return its PRF output.
Future<PrfCredential> createPrfCredential(PrfCredentialOptions opts) async {
  if (!isWebAuthnAvailable()) {
    mpcFail(
        'BACKEND_UNAVAILABLE', 'WebAuthn is not available in this environment');
  }
  final salt = opts.salt ?? mpcRandomBytes(prfSaltBytes);
  final userId = opts.userId ?? mpcRandomBytes(16);

  final publicKey = web.PublicKeyCredentialCreationOptions(
    challenge: mpcRandomBytes(32).toJS,
    rp: web.PublicKeyCredentialRpEntity(
      id: opts.rpId,
      name: opts.rpName ?? 'Sierpinski',
    ),
    user: web.PublicKeyCredentialUserEntity(
      id: userId.toJS,
      name: opts.userName ?? 'mpc-user',
      displayName: opts.userDisplayName ?? opts.userName ?? 'MPC user',
    ),
    pubKeyCredParams: [
      web.PublicKeyCredentialParameters(type: 'public-key', alg: -7),
      web.PublicKeyCredentialParameters(type: 'public-key', alg: -257),
    ].toJS,
    authenticatorSelection: web.AuthenticatorSelectionCriteria(
      authenticatorAttachment: 'platform',
      userVerification: 'required',
      residentKey: 'preferred',
    ),
    timeout: 60000,
    attestation: 'none',
    extensions: web.AuthenticationExtensionsClientInputs(
      prf: web.AuthenticationExtensionsPRFInputs(),
    ),
  );

  final cred = await web.window.navigator.credentials
      .create(web.CredentialCreationOptions(publicKey: publicKey))
      .toDart;
  if (cred == null) {
    mpcFail('SESSION_NOT_APPROVED', 'passkey creation was cancelled');
  }
  final pc = cred as web.PublicKeyCredential;
  final credentialId = pc.rawId.toDart.asUint8List();
  final prfOutput = await getPrfOutput(credentialId, salt, rpId: opts.rpId);
  return PrfCredential(
      credentialId: credentialId, prfOutput: prfOutput, salt: salt);
}

/// Evaluate the PRF for an existing credential and return the secret output.
Future<Uint8List> getPrfOutput(
  Uint8List credentialId,
  Uint8List salt, {
  String? rpId,
}) async {
  if (!isWebAuthnAvailable()) {
    mpcFail(
        'BACKEND_UNAVAILABLE', 'WebAuthn is not available in this environment');
  }
  final publicKey = web.PublicKeyCredentialRequestOptions(
    challenge: mpcRandomBytes(32).toJS,
    rpId: rpId ?? '',
    allowCredentials: [
      web.PublicKeyCredentialDescriptor(
          type: 'public-key', id: credentialId.toJS),
    ].toJS,
    userVerification: 'required',
    timeout: 60000,
    extensions: web.AuthenticationExtensionsClientInputs(
      prf: web.AuthenticationExtensionsPRFInputs(
        eval: web.AuthenticationExtensionsPRFValues(first: salt.toJS),
      ),
    ),
  );

  final credResult = await web.window.navigator.credentials
      .get(web.CredentialRequestOptions(publicKey: publicKey))
      .toDart;
  if (credResult == null) {
    mpcFail('SESSION_NOT_APPROVED', 'passkey assertion was cancelled');
  }
  final pc = credResult as web.PublicKeyCredential;
  final results = pc.getClientExtensionResults();
  final first = results.prf.results.first;
  if (first.isUndefinedOrNull) {
    mpcFail('BACKEND_UNAVAILABLE',
        'authenticator did not return a PRF output; use a passcode fallback');
  }
  return (first as JSArrayBuffer).toDart.asUint8List();
}

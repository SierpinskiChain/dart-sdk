/// WebAuthn-independent parts of the MPC sealed client-share helper.
/// Mirrors the non-browser parts of `sdk/ts/src/mpc-webauthn.ts`; the
/// credential/PRF functions are in `mpc_webauthn_stub.dart` (non-web) and
/// `mpc_webauthn_web.dart` (web).
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart' as cg;

import 'mpc_backup.dart';
import 'mpc_bytes.dart';
import 'mpc_types.dart';

final List<int> _prfInfo = utf8.encode('SPC/mpc/webauthn-prf/v1');
const int prfSaltBytes = 32;
const int pbkdf2Iterations = 210000;

final cg.Hkdf _hkdf = cg.Hkdf(hmac: cg.Hmac.sha256(), outputLength: 32);

/// Options for creating a PRF credential.
class PrfCredentialOptions {
  final String rpId;
  final String? rpName;
  final String? userName;
  final String? userDisplayName;
  final Uint8List? userId;
  final Uint8List? salt;

  const PrfCredentialOptions({
    required this.rpId,
    this.rpName,
    this.userName,
    this.userDisplayName,
    this.userId,
    this.salt,
  });
}

class PrfCredential {
  final Uint8List credentialId;
  final Uint8List prfOutput;
  final Uint8List salt;
  const PrfCredential({
    required this.credentialId,
    required this.prfOutput,
    required this.salt,
  });
}

/// The sealed form stored on the device (cipher + the PRF salt).
class SealedClientShare {
  final EncryptedShareBlob blob;
  final String account;
  final String groupPubkeyHex;
  final String policyId;
  final String prfSalt;
  final String credentialId;

  const SealedClientShare({
    required this.blob,
    required this.account,
    required this.groupPubkeyHex,
    required this.policyId,
    required this.prfSalt,
    required this.credentialId,
  });

  Map<String, Object?> toJson() => {
        'blob': blob.toJson(),
        'account': account,
        'groupPubkeyHex': groupPubkeyHex,
        'policyId': policyId,
        'prfSalt': prfSalt,
        'credentialId': credentialId,
      };

  factory SealedClientShare.fromJson(Map<String, dynamic> m) =>
      SealedClientShare(
        blob: EncryptedShareBlob.fromJson(m['blob'] is Map
            ? Map<String, dynamic>.from(m['blob'] as Map)
            : const {}),
        account: '${m['account'] ?? ''}',
        groupPubkeyHex: '${m['groupPubkeyHex'] ?? ''}',
        policyId: '${m['policyId'] ?? ''}',
        prfSalt: '${m['prfSalt'] ?? ''}',
        credentialId: '${m['credentialId'] ?? ''}',
      );
}

/// HKDF the PRF secret into a 32-byte AES-GCM key that wraps `D1`.
Future<Uint8List> derivePrfWrapKey(Uint8List prfOutput, Uint8List salt) async {
  final derived = await _hkdf.deriveKey(
    secretKey: cg.SecretKey(prfOutput),
    nonce: salt,
    info: _prfInfo,
  );
  return Uint8List.fromList(await derived.extractBytes());
}

/// PBKDF2 passcode fallback (returns a 32-byte AES-GCM key).
Future<Uint8List> derivePasscodeKey(
  String passcode,
  Uint8List salt, {
  int iterations = pbkdf2Iterations,
}) async {
  if (passcode.length < 8) {
    mpcFail('UNAUTHORIZED', 'passcode must be at least 8 characters');
  }
  final kdf = cg.Pbkdf2(
      macAlgorithm: cg.Hmac.sha256(), iterations: iterations, bits: 256);
  final derived = await kdf.deriveKey(
    secretKey: cg.SecretKey(utf8.encode(passcode)),
    nonce: salt,
  );
  return Uint8List.fromList(await derived.extractBytes());
}

/// Unseal the client share with a key produced by PRF or the passcode fallback.
Future<Uint8List> unwrapClientShare(SealedClientShare share, Uint8List key) {
  return openBytes(
      share.blob,
      key,
      shareAad(ShareBackupMeta(
        account: share.account,
        groupPubkeyHex: share.groupPubkeyHex,
        policyId: share.policyId,
      )));
}

/// Recover the PRF salt/credential id from a sealed share (both are public).
({Uint8List salt, Uint8List credentialId}) sealedShareSecrets(
    SealedClientShare share) {
  return (
    salt: mpcBase64ToBytes(share.prfSalt),
    credentialId: mpcBase64ToBytes(share.credentialId),
  );
}

/// Serialize a sealed share for storage.
String encodeSealedShare(SealedClientShare share) => jsonEncode(share.toJson());

SealedClientShare decodeSealedShare(Object raw) {
  Object? value = raw;
  if (raw is String) {
    try {
      value = jsonDecode(raw);
    } catch (_) {
      mpcFail('INVALID_ENVELOPE', 'sealed share is not valid JSON');
    }
  }
  if (value is! Map) {
    mpcFail('INVALID_ENVELOPE', 'sealed share is missing required fields');
  }
  final o = Map<String, dynamic>.from(value);
  if (o['account'] is! String ||
      o['groupPubkeyHex'] is! String ||
      o['policyId'] is! String ||
      o['prfSalt'] is! String ||
      o['credentialId'] is! String ||
      o['blob'] is! Map) {
    mpcFail('INVALID_ENVELOPE', 'sealed share is missing required fields');
  }
  return SealedClientShare.fromJson(o);
}

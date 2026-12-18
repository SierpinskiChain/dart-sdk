/// App Namespace grant envelopes — TypeScript mirror of
/// `zig/src/core/app_grant.zig` (via `sdk/ts/src/app-grant.ts`).
///
/// The app key is sealed to a member's ML-KEM-768 public key with the
/// `kem-wrap` v1 envelope. The node never sees the key; the chain carries only
/// the 32-byte commitment returned by [appGrantCommitment].
///
/// Plaintext layout (little-endian integers):
///   [0..32] app_key  [32..40] namespace_id  [40..48] member  [48..50] key_version
library;

import 'dart:typed_data';

import 'package:blake3_dart/blake3_dart.dart';

import 'bytes.dart';
import 'kem_wrap.dart';

const int appKeyLen = 32;
const int grantPlaintextLen = appKeyLen + 8 + 8 + 2;
const String grantCommitmentDomain = 'spc-app-grant-v2';

/// Total length of an app grant envelope for a valid plaintext.
final int grantEnvelopeLen = envelopeLen(grantPlaintextLen);

final List<int> _domain = grantCommitmentDomain.codeUnits;
final BigInt _maxU64 = (BigInt.one << 64) - BigInt.one;

/// Binding metadata carried inside a grant envelope.
class AppGrantBinding {
  final Object namespaceId; // BigInt | int | String
  final Object member; // BigInt | int | String
  final int keyVersion;

  const AppGrantBinding({
    required this.namespaceId,
    required this.member,
    required this.keyVersion,
  });
}

/// An opened grant envelope.
class AppGrantOpening {
  final Uint8List appKey;
  final BigInt namespaceId;
  final BigInt member;
  final int keyVersion;
  const AppGrantOpening({
    required this.appKey,
    required this.namespaceId,
    required this.member,
    required this.keyVersion,
  });
}

BigInt _toU64(Object value, String field) {
  final n = value is BigInt ? value : BigInt.parse('$value');
  if (n.isNegative || n > _maxU64) {
    throw ArgumentError('$field must fit in u64');
  }
  return n;
}

void _writeU64Le(Uint8List out, int offset, BigInt value) {
  var v = value;
  for (var i = 0; i < 8; i++) {
    out[offset + i] = (v & BigInt.from(0xff)).toInt();
    v >>= 8;
  }
}

BigInt _readU64Le(Uint8List input, int offset) {
  var v = BigInt.zero;
  for (var i = 7; i >= 0; i--) {
    v = (v << 8) | BigInt.from(input[offset + i]);
  }
  return v;
}

/// Seal `appKey` for one member. `recipientPk` is an ML-KEM-768 public key.
Future<Uint8List> sealAppGrant(
  Uint8List appKey,
  Uint8List recipientPk,
  AppGrantBinding binding,
) async {
  if (appKey.length != appKeyLen) {
    throw ArgumentError('app key must be $appKeyLen bytes');
  }
  if (binding.keyVersion <= 0 || binding.keyVersion > 0xffff) {
    throw ArgumentError('keyVersion must be 1..65535');
  }
  final plaintext = Uint8List(grantPlaintextLen);
  plaintext.setAll(0, appKey);
  _writeU64Le(plaintext, appKeyLen, _toU64(binding.namespaceId, 'namespaceId'));
  _writeU64Le(plaintext, appKeyLen + 8, _toU64(binding.member, 'member'));
  plaintext[appKeyLen + 16] = binding.keyVersion & 0xff;
  plaintext[appKeyLen + 17] = (binding.keyVersion >> 8) & 0xff;
  try {
    return await wrapSecret(recipientPk, plaintext);
  } finally {
    plaintext.fillRange(0, plaintext.length, 0);
  }
}

/// Open a grant envelope with the member's ML-KEM-768 secret key.
Future<AppGrantOpening> openAppGrant(
  Uint8List recipientSk,
  Uint8List envelope,
) async {
  final ptLen = envelopePlaintextLen(envelope);
  if (ptLen != grantPlaintextLen) {
    throw ArgumentError('not an app grant envelope');
  }
  final plaintext = await unwrapSecret(recipientSk, envelope);
  try {
    final namespaceId = _readU64Le(plaintext, appKeyLen);
    final member = _readU64Le(plaintext, appKeyLen + 8);
    final keyVersion =
        plaintext[appKeyLen + 16] | (plaintext[appKeyLen + 17] << 8);
    return AppGrantOpening(
      appKey: Uint8List.fromList(plaintext.sublist(0, appKeyLen)),
      namespaceId: namespaceId,
      member: member,
      keyVersion: keyVersion,
    );
  } finally {
    plaintext.fillRange(0, plaintext.length, 0);
  }
}

/// The `commitment` argument `appGrant` carries on-chain.
Uint8List appGrantCommitment(Uint8List envelope) {
  return Uint8List.fromList(blake3(concatBytes([_domain, envelope])));
}

/// Hex form of [appGrantCommitment], as the RPC expects it.
String appGrantCommitmentHex(Uint8List envelope) =>
    toHex(appGrantCommitment(envelope));

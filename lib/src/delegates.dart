/// Delegated contract-write sessions (`docs/delegated-contract-write-session.md`).
///
/// Mirrors `sdk/ts/src/delegates.ts`. The owner signs ONE grant op
/// (`callerDelegateGrant`) authorizing a delegate key to call one contract
/// method until an expiry; the app then signs each `callContract` with the
/// delegate key over [contractDelegateCallMessage].
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:blake3_dart/blake3_dart.dart';

import 'site.dart' show addressToPrincipal, isV3SpAddress;

/// Longest lifetime a grant may have (1 hour), enforced at apply time.
const int maxGrantLifetimeMs = 60 * 60 * 1000;
const int maxAddressLen = 47;
const int maxMethodLen = 31;

/// BLAKE3-256 of the delegate public-key bytes — mirrors `delegates.pubkeyHash`.
Uint8List delegatePubkeyHash(List<int> pk) => blake3(Uint8List.fromList(pk));

/// `spc-contract-call-delegate-v1|<chain_id>|<owner_sp>|<contract>|<method>|<args>|<ts_ms>|<nonce>`
List<int> contractDelegateCallMessage(
  Object chainId,
  String owner,
  String contract,
  String method,
  String args,
  int timestampMs,
  int nonce,
) =>
    utf8.encode(
      'spc-contract-call-delegate-v1|$chainId|$owner|$contract|$method|$args|$timestampMs|$nonce',
    );

/// Encode the `caller_delegate_grant` op_data:
///   [owner:8 LE][pk_hash:32][alg:1][con_len:1][con][meth_len:1][meth]
///   [expiry:8 LE][max_uses:8 LE][grant_nonce:8 LE]
Uint8List encodeDelegateGrantOp({
  required String owner,
  required List<int> delegatePubkey,
  required String contract,
  required String method,
  required int expiryMs,
  required int grantNonce,
  int delegateAlg = 1,
  int maxUses = 0,
}) {
  if (!isV3SpAddress(owner)) {
    throw FormatException('invalid v3 .sp address: $owner');
  }
  final contractBytes = utf8.encode(contract);
  final methodBytes = utf8.encode(method);
  if (contractBytes.isEmpty || contractBytes.length > maxAddressLen) {
    throw ArgumentError('contract must be 1..47 bytes');
  }
  if (methodBytes.isEmpty || methodBytes.length > maxMethodLen) {
    throw ArgumentError('method must be 1..31 bytes');
  }
  final ownerBytes = _u64le(addressToPrincipal(owner));
  final pkHash = delegatePubkeyHash(delegatePubkey);
  final out = BytesBuilder(copy: false)
    ..add(ownerBytes)
    ..add(pkHash)
    ..addByte(delegateAlg)
    ..addByte(contractBytes.length)
    ..add(contractBytes)
    ..addByte(methodBytes.length)
    ..add(methodBytes)
    ..add(_u64le(BigInt.from(expiryMs)))
    ..add(_u64le(BigInt.from(maxUses)))
    ..add(_u64le(BigInt.from(grantNonce)));
  return out.toBytes();
}

/// Encode the `caller_delegate_revoke` op_data:
///   [owner:8 LE][pk_hash:32][grant_id:8 LE]
Uint8List encodeDelegateRevokeOp(
  String owner,
  BigInt grantId, {
  List<int>? pkHash,
}) {
  if (!isV3SpAddress(owner)) {
    throw FormatException('invalid v3 .sp address: $owner');
  }
  final out = Uint8List(48);
  out.setRange(0, 8, _u64le(addressToPrincipal(owner)));
  if (pkHash != null) {
    out.setRange(8, 8 + (pkHash.length < 32 ? pkHash.length : 32), pkHash);
  }
  out.setRange(40, 48, _u64le(grantId));
  return out;
}

/// Deterministic grant id, matching `delegates.deriveGrantId` (node).
BigInt deriveGrantId(
  String owner,
  List<int> delegatePubkey,
  String contract,
  String method,
) {
  if (!isV3SpAddress(owner)) {
    throw FormatException('invalid v3 .sp address: $owner');
  }
  final builder = BytesBuilder(copy: false)
    ..add(utf8.encode('spc-delegate-grant-id-v1'))
    ..add(_u64le(addressToPrincipal(owner)))
    ..add(delegatePubkeyHash(delegatePubkey))
    ..add(utf8.encode(contract))
    ..add(utf8.encode(method));
  final digest = blake3(builder.toBytes());
  var out = BigInt.zero;
  for (var i = 7; i >= 0; i--) {
    out = (out << 8) | BigInt.from(digest[i]);
  }
  return out;
}

Uint8List _u64le(BigInt value) {
  // Build the 64-bit mask from a shift so the literal is JS-safe (a hex
  // literal >2^53 fails `dart compile js`).
  final mask = (BigInt.one << 64) - BigInt.one;
  var x = value & mask;
  final out = Uint8List(8);
  for (var i = 0; i < 8; i++) {
    out[i] = (x & BigInt.from(0xff)).toInt();
    x >>= 8;
  }
  return out;
}

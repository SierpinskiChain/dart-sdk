/// Signing domain separation — mirrors `sdk/ts/src/domain.ts` and the Zig
/// `core/domain.zig`. The wire layout must stay byte-for-byte identical.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:blake3_dart/blake3_dart.dart';

import 'bytes.dart';

const int sigVersionLegacy = 1;
const int sigVersionV2 = 2;
const int sigVersionV3 = 3;
const int sigVersionV4 = 4;

/// Fixed domain prefix for every v2 preimage (ASCII, 6 bytes).
const String domainPrefix = 'SPC/v2';

/// Fixed domain prefix for every v3 preimage (ASCII, 6 bytes).
const String domainPrefixV3 = 'SPC/v3';

/// Domain tags for v2/v3 preimages.
abstract final class DomainTag {
  static const int transfer = 1;
  static const int callerAuth = 2;
  static const int mpcThreshold = 3;
  static const int oraclePrice = 4;
  static const int oracleReserve = 5;
  static const int auditTip = 6;
  static const int btcWithdraw = 7;
  static const int storagePor = 8;
  static const int tokenTransfer = 9;
  static const int blockProposal = 10;
}

Uint8List _utf8(String s) => Uint8List.fromList(utf8.encode(s));

/// One-byte length prefix (matching the Zig `putBytes` + `@min(len, max)`).
Uint8List _lp1(List<int> bytes, [int max = 255]) {
  final n = bytes.length < max ? bytes.length : max;
  return concatBytes([
    Uint8List.fromList([n]),
    Uint8List.sublistView(Uint8List.fromList(bytes), 0, n),
  ]);
}

/// Two-byte little-endian length prefix (matching the Zig `putU16`).
Uint8List _lp2(List<int> bytes, [int max = 256]) {
  final n = bytes.length < max ? bytes.length : max;
  return concatBytes([
    u16le(n),
    Uint8List.sublistView(Uint8List.fromList(bytes), 0, n),
  ]);
}

Uint8List _header(int tag, BigInt chainId) => concatBytes([
      _utf8(domainPrefix),
      Uint8List.fromList([tag]),
      u64le(chainId),
    ]);

Uint8List _headerV3(int tag, BigInt chainId, int alg) => concatBytes([
      _utf8(domainPrefixV3),
      Uint8List.fromList([tag]),
      u64le(chainId),
      Uint8List.fromList([alg & 0xff]),
    ]);

/// v2 native transfer preimage.
Uint8List transferPreimage(
  BigInt chainId,
  String from,
  String to,
  BigInt amount,
  BigInt nonce,
) =>
    concatBytes([
      _header(DomainTag.transfer, chainId),
      _lp1(_utf8(from)),
      _lp1(_utf8(to)),
      u64le(amount),
      u64le(nonce),
    ]);

/// v2 token transfer preimage (binds the sender).
Uint8List tokenTransferPreimage(
  BigInt chainId,
  String from,
  String tokenSymbol,
  String to,
  BigInt amount,
  BigInt nonce,
) =>
    concatBytes([
      _header(DomainTag.tokenTransfer, chainId),
      _lp1(_utf8(from)),
      _lp1(_utf8(tokenSymbol), 32),
      _lp1(_utf8(to)),
      u64le(amount),
      u64le(nonce),
    ]);

/// v2 caller-auth preimage.
Uint8List callerAuthPreimage(
  BigInt chainId,
  String method,
  BigInt principal,
  BigInt timestampMs,
  BigInt nonce,
) =>
    concatBytes([
      _header(DomainTag.callerAuth, chainId),
      _lp2(_utf8(method)),
      u64le(principal),
      u64le(timestampMs),
      u64le(nonce),
    ]);

/// v2 MPC threshold-execution preimage.
Uint8List mpcThresholdPreimage(
  BigInt chainId,
  BigInt accountId,
  BigInt txId,
  int proposalType,
  Uint8List data,
) =>
    concatBytes([
      _header(DomainTag.mpcThreshold, chainId),
      u64le(accountId),
      u64le(txId),
      Uint8List.fromList([proposalType & 0xff]),
      _lp2(data),
    ]);

/// Legacy v1 caller-auth bytes: BLAKE3(method)[0..8] || principal_le8 ||
/// timestamp_ms_le8 || nonce_le8.
Uint8List callerAuthSigningBytesLegacy(
  String method,
  BigInt principal,
  BigInt timestampMs,
  BigInt nonce,
) {
  final digest = blake3(_utf8(method));
  return concatBytes([
    Uint8List.fromList(digest.sublist(0, 8)),
    u64le(principal),
    u64le(timestampMs),
    u64le(nonce),
  ]);
}

/// Principal id from a public key: BLAKE3(pubkey)[0..8] as a LE u64.
BigInt issuerIdFromPublicKey(Uint8List pubkey) {
  final digest = blake3(pubkey);
  return readU64le(digest.sublist(0, 8));
}

/// v3 native transfer preimage: `"SPC/v3" || tag || chain_id || alg || ...`.
Uint8List transferPreimageV3(
  BigInt chainId,
  String from,
  String to,
  BigInt amount,
  BigInt nonce,
  int alg,
) =>
    concatBytes([
      _headerV3(DomainTag.transfer, chainId, alg),
      _lp1(_utf8(from)),
      _lp1(_utf8(to)),
      u64le(amount),
      u64le(nonce),
    ]);

/// v3 token-transfer preimage.
Uint8List tokenTransferPreimageV3(
  BigInt chainId,
  String from,
  String tokenSymbol,
  String to,
  BigInt amount,
  BigInt nonce,
  int alg,
) =>
    concatBytes([
      _headerV3(DomainTag.tokenTransfer, chainId, alg),
      _lp1(_utf8(from)),
      _lp1(_utf8(tokenSymbol), 32),
      _lp1(_utf8(to)),
      u64le(amount),
      u64le(nonce),
    ]);

/// v3 caller-auth preimage.
Uint8List callerAuthPreimageV3(
  BigInt chainId,
  String method,
  BigInt principal,
  BigInt timestampMs,
  BigInt nonce,
  int alg,
) =>
    concatBytes([
      _headerV3(DomainTag.callerAuth, chainId, alg),
      _lp2(_utf8(method)),
      u64le(principal),
      u64le(timestampMs),
      u64le(nonce),
    ]);

/// Build the contract-call signing message:
/// `spc-contract-call-v1|{chain_id}|{contract_sp}|{method}|{args}|{ts}|{nonce}`.
String contractCallSigningMessage(
  String contractSp,
  String method,
  String args,
  int timestampMs,
  int nonce,
  BigInt chainId,
) =>
    'spc-contract-call-v1|$chainId|$contractSp|$method|$args|$timestampMs|$nonce';

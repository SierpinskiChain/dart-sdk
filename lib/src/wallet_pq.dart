/// Post-quantum signing for the Sierpinski wallet (P23-T5) — mirrors
/// `sdk/ts/src/wallet-pq.ts` and `zig/src/crypto/pq.zig`.
///
/// Key derivation: ML-DSA has no SLIP-0010 lattice path, so a 32-byte seed is
/// derived with HKDF-SHA256 from the Ed25519 HD key (info = algorithm name).
///
/// Envelopes:
///   - hybrid (`sig_version` 3, alg 4/5): Ed25519 ‖ ML-DSA, both must verify;
///   - PQ only (`sig_version` 4, alg 2/3): ML-DSA only (after sunset).
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:blake3_dart/blake3_dart.dart';
import 'package:crypto/crypto.dart' as crypto;
import 'package:pqcrypto/pqcrypto.dart';

import 'base58.dart';
import 'bytes.dart';
import 'domain.dart';
import 'wallet_slip0010.dart';

/// Address-registry algorithm IDs (consensus-critical).
abstract final class PqAlg {
  static const int ed25519 = 1;
  static const int mldsa65 = 2;
  static const int mldsa87 = 3;
  static const int hybridEd25519Mldsa65 = 4;
  static const int hybridEd25519Mldsa87 = 5;
}

/// v3 address body: 44 Base58 chars + ".sp" = 47.
const int v3AddressLen = 44;
const int v3FullLen = v3AddressLen + 3;

const String _addressV3Domain = 'sierpinski-address-v3';
const String _pqKdfSalt = 'sierpinski-pq-mldsa-v1';

/// v3 address: `Base58(Blake3("sierpinski-address-v3" ‖ alg ‖ u16le(len(pk)) ‖ pk)[0..32])`
/// left-padded with '1' to 44 chars, plus ".sp".
String addressV3(int alg, Uint8List pk) {
  final input = concatBytes([
    utf8.encode(_addressV3Domain),
    Uint8List.fromList([alg & 0xff]),
    u16le(pk.length),
    pk,
  ]);
  final digest = blake3(input);
  final body = base58Encode(digest).padLeft(v3AddressLen, '1');
  return '$body.sp';
}

/// True when [addr] is a 47-char v3 `.sp` address.
bool isV3Address(String addr) =>
    addr.length == v3FullLen && addr.endsWith('.sp');

/// v3 contract address: the same commitment with the contract name as a
/// CREATE2-style salt (matches `address.pubkeyToContractAddressV3`).
String contractAddressV3(int alg, Uint8List pk, Object salt) {
  final saltBytes = salt is String
      ? Uint8List.fromList(utf8.encode(salt))
      : salt as Uint8List;
  final input = concatBytes([
    utf8.encode(_addressV3Domain),
    Uint8List.fromList([alg & 0xff]),
    u16le(pk.length),
    pk,
    u16le(saltBytes.length),
    saltBytes,
  ]);
  final digest = blake3(input);
  final body = base58Encode(digest).padLeft(v3AddressLen, '1');
  return '$body.sp';
}

/// A v3 account: address + address-registry algorithm id.
class PqAccount {
  final String address;
  final int alg;
  const PqAccount(this.address, this.alg);
}

/// Algorithm parameter-set name for ML-DSA.
enum PqParam { mldsa65, mldsa87 }

DilithiumParams _params(PqParam p) =>
    p == PqParam.mldsa87 ? DilithiumParams.mlDsa87 : DilithiumParams.mlDsa65;

/// Derived ML-DSA key material.
class PqKey {
  final PqParam alg;
  final Uint8List seed;
  final Uint8List publicKey;
  final Uint8List secretKey;
  const PqKey({
    required this.alg,
    required this.seed,
    required this.publicKey,
    required this.secretKey,
  });
}

List<int> _hkdfSha256(Uint8List ikm, List<int> salt, List<int> info, int len) {
  // Extract
  final prk = crypto.Hmac(crypto.sha256, salt).convert(ikm).bytes;
  // Expand
  final out = <int>[];
  var t = <int>[];
  var counter = 1;
  while (out.length < len) {
    t = crypto.Hmac(crypto.sha256, prk).convert([...t, ...info, counter]).bytes;
    out.addAll(t);
    counter++;
  }
  return out.sublist(0, len);
}

/// Deterministically derive an ML-DSA key from an Ed25519 HD key.
PqKey derivePqKey(HdKey key, {PqParam alg = PqParam.mldsa65}) {
  final name = alg == PqParam.mldsa87 ? 'mldsa87' : 'mldsa65';
  final seed = Uint8List.fromList(
    _hkdfSha256(key.privateKey, utf8.encode(_pqKdfSalt), utf8.encode(name), 32),
  );
  final (pk, sk) = MlDsa.generateKeyPairSeeded(_params(alg), seed);
  return PqKey(alg: alg, seed: seed, publicKey: pk, secretKey: sk);
}

/// Deterministic ML-DSA key generation from a raw 32-byte seed — the KAT
/// entry point (`generateKeyPairSeeded`). Returns `(publicKey, secretKey)`.
(Uint8List, Uint8List) pqKeyPairFromSeed(
  Uint8List seed, {
  PqParam alg = PqParam.mldsa65,
}) =>
    MlDsa.generateKeyPairSeeded(_params(alg), seed);

/// Deterministic ML-DSA signature (matches Zig `signer(null)`).
Uint8List pqSign(PqParam alg, Uint8List msg, Uint8List secretKey) =>
    MlDsa.signDeterministic(secretKey, msg, _params(alg));

/// Verify an ML-DSA signature.
bool pqVerify(PqParam alg, Uint8List sig, Uint8List msg, Uint8List pk) =>
    MlDsa.verify(pk, msg, sig, _params(alg));

/// Derive the v3 address for an Ed25519 HD key. `hybrid` (default) commits to
/// Ed25519‖ML-DSA; `pq-only` commits to the ML-DSA key alone.
Future<PqAccount> pqAccountAddress(
  HdKey key, {
  String mode = 'hybrid',
  PqParam alg = PqParam.mldsa65,
}) async {
  final pq = derivePqKey(key, alg: alg);
  if (mode == 'pq-only') {
    final a = alg == PqParam.mldsa87 ? PqAlg.mldsa87 : PqAlg.mldsa65;
    return PqAccount(addressV3(a, pq.publicKey), a);
  }
  final a = alg == PqParam.mldsa87
      ? PqAlg.hybridEd25519Mldsa87
      : PqAlg.hybridEd25519Mldsa65;
  final edPk = await toPublicKeyBytes(key);
  return PqAccount(addressV3(a, concatBytes([edPk, pq.publicKey])), a);
}

/// A transfer signed with a v3/v4 post-quantum envelope.
class PqSignedTx {
  final String from;
  final String to;
  final BigInt amount;
  final BigInt nonce;

  /// Concatenated signature: `ed25519‖mldsa` (hybrid) or `mldsa` (PQ-only).
  final String signature;

  /// Concatenated public key, matching the signature layout.
  final String pubkey;
  final int sigVersion;
  final int alg;

  const PqSignedTx({
    required this.from,
    required this.to,
    required this.amount,
    required this.nonce,
    required this.signature,
    required this.pubkey,
    required this.sigVersion,
    required this.alg,
  });
}

/// Options for PQ signing.
class PqSignOptions {
  final BigInt? chainId;

  /// `hybrid` (default) protects against a break of either scheme.
  final String mode;
  final PqParam alg;
  const PqSignOptions({
    this.chainId,
    this.mode = 'hybrid',
    this.alg = PqParam.mldsa65,
  });
}

/// Sign a native transfer with a post-quantum envelope.
Future<PqSignedTx> signTransferPq(
  HdKey key,
  String from,
  String to,
  BigInt amount,
  BigInt nonce, {
  PqSignOptions opts = const PqSignOptions(),
}) async {
  final pq = derivePqKey(key, alg: opts.alg);
  final pxIs87 = opts.alg == PqParam.mldsa87;

  if (opts.mode == 'pq-only') {
    final alg = pxIs87 ? PqAlg.mldsa87 : PqAlg.mldsa65;
    final msg = transferPreimageV3(
        opts.chainId ?? BigInt.zero, from, to, amount, nonce, alg);
    final signature = pqSign(opts.alg, msg, pq.secretKey);
    return PqSignedTx(
      from: from,
      to: to,
      amount: amount,
      nonce: nonce,
      signature: toHex(signature),
      pubkey: toHex(pq.publicKey),
      sigVersion: sigVersionV4,
      alg: alg,
    );
  }

  final alg = pxIs87 ? PqAlg.hybridEd25519Mldsa87 : PqAlg.hybridEd25519Mldsa65;
  final msg = transferPreimageV3(
      opts.chainId ?? BigInt.zero, from, to, amount, nonce, alg);
  final edSig = await sign(key, msg);
  final pqSig = pqSign(opts.alg, msg, pq.secretKey);
  final edPk = await toPublicKeyBytes(key);
  return PqSignedTx(
    from: from,
    to: to,
    amount: amount,
    nonce: nonce,
    signature: toHex(concatBytes([edSig, pqSig])),
    pubkey: toHex(concatBytes([edPk, pq.publicKey])),
    sigVersion: sigVersionV3,
    alg: alg,
  );
}

/// A contract call signed with a PQ envelope.
class PqSignedContractCall {
  final String callerPubkey;
  final String callerSignature;
  final int callerTsMs;
  final int callerNonce;
  final int callerAlg;
  final int callerSigVersion;

  const PqSignedContractCall({
    required this.callerPubkey,
    required this.callerSignature,
    required this.callerTsMs,
    required this.callerNonce,
    required this.callerAlg,
    required this.callerSigVersion,
  });

  Map<String, Object?> toJson() => {
        'caller_pubkey': callerPubkey,
        'caller_signature': callerSignature,
        'caller_ts_ms': callerTsMs,
        'caller_nonce': callerNonce,
        'caller_alg': callerAlg,
        'caller_sig_version': callerSigVersion,
      };
}

/// Sign a contract call with a PQ envelope.
Future<PqSignedContractCall> signContractCallPq(
  HdKey key,
  String contractSp,
  String method,
  String args,
  int nonce, {
  BigInt? chainId,
  String mode = 'hybrid',
  PqParam alg = PqParam.mldsa65,
  int? timestampMs,
}) async {
  final ts = timestampMs ?? DateTime.now().millisecondsSinceEpoch;
  final msg = Uint8List.fromList(
    utf8.encode(contractCallSigningMessage(
        contractSp, method, args, ts, nonce, chainId ?? BigInt.zero)),
  );
  final pq = derivePqKey(key, alg: alg);
  final edPk = await toPublicKeyBytes(key);
  final pxIs87 = alg == PqParam.mldsa87;

  if (mode == 'pq-only') {
    final a = pxIs87 ? PqAlg.mldsa87 : PqAlg.mldsa65;
    return PqSignedContractCall(
      callerPubkey: toHex(pq.publicKey),
      callerSignature: toHex(pqSign(alg, msg, pq.secretKey)),
      callerTsMs: ts,
      callerNonce: nonce,
      callerAlg: a,
      callerSigVersion: sigVersionV4,
    );
  }

  final a = pxIs87 ? PqAlg.hybridEd25519Mldsa87 : PqAlg.hybridEd25519Mldsa65;
  final edSig = await sign(key, msg);
  final pqSig = pqSign(alg, msg, pq.secretKey);
  return PqSignedContractCall(
    callerPubkey: toHex(concatBytes([edPk, pq.publicKey])),
    callerSignature: toHex(concatBytes([edSig, pqSig])),
    callerTsMs: ts,
    callerNonce: nonce,
    callerAlg: a,
    callerSigVersion: sigVersionV3,
  );
}

/// Verify a v3/v4 transfer envelope exactly as a node does.
Future<bool> verifyTransferPq(PqSignedTx tx, {BigInt? chainId}) async {
  final pk = fromHex(tx.pubkey);
  final sig = fromHex(tx.signature);
  final msg = transferPreimageV3(
      chainId ?? BigInt.zero, tx.from, tx.to, tx.amount, tx.nonce, tx.alg);

  if (tx.sigVersion == sigVersionV4) {
    final px = tx.alg == PqAlg.mldsa87 ? PqParam.mldsa87 : PqParam.mldsa65;
    return pqVerify(px, sig, msg, pk);
  }
  if (tx.sigVersion != sigVersionV3) return false;

  // Hybrid: verify the Ed25519 half, then the ML-DSA half.
  final px =
      tx.alg == PqAlg.hybridEd25519Mldsa87 ? PqParam.mldsa87 : PqParam.mldsa65;
  final edPk = sliceBytes(pk, 0, 32);
  final pqPk = sliceBytes(pk, 32);
  final edSig = sliceBytes(sig, 0, 64);
  final pqSig = sliceBytes(sig, 64);
  final edOk = await verify(edSig, msg, edPk);
  if (!edOk) return false;
  return pqVerify(px, pqSig, msg, pqPk);
}

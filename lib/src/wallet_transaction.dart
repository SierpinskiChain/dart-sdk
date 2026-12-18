/// Signed transaction format matching the Zig `SignedTx` struct — mirrors
/// `sdk/ts/src/wallet-transaction.ts`. All hex strings are lowercase.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'bytes.dart';
import 'domain.dart';
import 'wallet_pq.dart';
import 'wallet_slip0010.dart';

/// A signed native transfer ready for `sendTransaction`.
class SignedTx {
  final String from;
  final String to;
  final BigInt amount;
  final BigInt nonce;

  /// 64-byte ed25519 signature, or the concatenated PQ envelope, lowercase hex.
  final String signature;

  /// Sender public key (Ed25519 or hybrid), lowercase hex.
  final String pubkey;

  /// Signature domain version: 1 legacy, 2 chain-bound, 3 hybrid PQ, 4 PQ-only.
  final int? sigVersion;

  /// Address-registry algorithm ID for v3/v4 PQ envelopes (2–5).
  final int? alg;

  const SignedTx({
    required this.from,
    required this.to,
    required this.amount,
    required this.nonce,
    required this.signature,
    required this.pubkey,
    this.sigVersion,
    this.alg,
  });
}

/// Signing options for [signTransaction].
class SignOptions {
  /// Chain id bound into v2 preimages. Defaults to 0 (devnet).
  final BigInt? chainId;

  /// Signature domain version: 1 legacy or 2 chain-bound (or 3/4 for PQ).
  final int version;

  const SignOptions({this.chainId, this.version = sigVersionLegacy});
}

/// The legacy (v1) bytes that are signed: from(15) + to(15) + amount(8 LE) +
/// nonce(8 LE) — 46 bytes.
Uint8List signingBytes(String from, String to, BigInt amount, BigInt nonce) {
  final buf = Uint8List(46);
  final f = utf8.encode(from.length > 15 ? from.substring(0, 15) : from);
  final t = utf8.encode(to.length > 15 ? to.substring(0, 15) : to);
  buf.setRange(0, f.length < 15 ? f.length : 15, f);
  buf.setRange(15, 15 + (t.length < 15 ? t.length : 15), t);
  buf.setRange(30, 38, u64le(amount));
  buf.setRange(38, 46, u64le(nonce));
  return buf;
}

/// The v2 (chain-id domain-separated) bytes that are signed.
Uint8List signingBytesV2(
  BigInt chainId,
  String from,
  String to,
  BigInt amount,
  BigInt nonce,
) =>
    transferPreimage(chainId, from, to, amount, nonce);

/// Sign a transfer and return a [SignedTx].
Future<SignedTx> signTransaction(
  HdKey key,
  String from,
  String to,
  BigInt amount,
  BigInt nonce, {
  SignOptions opts = const SignOptions(),
}) async {
  final msg = opts.version == sigVersionV2
      ? signingBytesV2(opts.chainId ?? BigInt.zero, from, to, amount, nonce)
      : signingBytes(from, to, amount, nonce);
  final sig = await sign(key, msg);
  final pub = await toPublicKeyBytes(key);
  return SignedTx(
    from: from,
    to: to,
    amount: amount,
    nonce: nonce,
    signature: toHex(sig),
    pubkey: toHex(pub),
    sigVersion: opts.version == sigVersionV2 ? sigVersionV2 : null,
  );
}

/// Verify a [SignedTx] signature. Returns true if valid.
Future<bool> verifyTransaction(SignedTx tx, {BigInt? chainId}) async {
  try {
    final sig = fromHex(tx.signature);
    final pub = fromHex(tx.pubkey);
    // The signing key must control the debit address.
    if (!_pubkeyOwnsAddress(pub, tx.from, tx.alg)) return false;
    final msg = tx.sigVersion == sigVersionV2
        ? signingBytesV2(
            chainId ?? BigInt.zero, tx.from, tx.to, tx.amount, tx.nonce)
        : signingBytes(tx.from, tx.to, tx.amount, tx.nonce);
    return await verify(sig, msg, pub);
  } catch (_) {
    return false;
  }
}

bool _pubkeyOwnsAddress(Uint8List pub, String addr, int? alg) {
  final norm = addr.endsWith('.sp') ? addr : '$addr.sp';
  final body = norm.substring(0, norm.length - 3);
  if (body.length == 44) {
    if (alg == null) return false;
    return addressV3(alg, pub) == norm;
  }
  return pubkeyToAddressV1(pub) == norm || pubkeyToAddressV2(pub) == norm;
}

/// Caller-auth fields for an authenticated RPC call.
class SignedCallerAuth {
  final String callerPubkey;
  final String callerSignature;
  final int callerTsMs;
  final int callerNonce;
  final int callerSigVersion;

  const SignedCallerAuth({
    required this.callerPubkey,
    required this.callerSignature,
    required this.callerTsMs,
    required this.callerNonce,
    required this.callerSigVersion,
  });

  Map<String, Object?> toJson() => {
        'caller_pubkey': callerPubkey,
        'caller_signature': callerSignature,
        'caller_ts_ms': callerTsMs,
        'caller_nonce': callerNonce,
        'caller_sig_version': callerSigVersion,
      };
}

/// Sign an authenticated RPC caller (see `RpcServer.verifySignedCallerAuth`).
Future<SignedCallerAuth> signCallerAuth(
  HdKey key,
  String method,
  BigInt principal,
  int nonce, {
  BigInt? chainId,
  int version = sigVersionV2,
  int? timestampMs,
}) async {
  final ts = timestampMs ?? DateTime.now().millisecondsSinceEpoch;
  final msg = version == sigVersionV2
      ? callerAuthPreimage(chainId ?? BigInt.zero, method, principal,
          BigInt.from(ts), BigInt.from(nonce))
      : callerAuthSigningBytesLegacy(
          method, principal, BigInt.from(ts), BigInt.from(nonce));
  final sig = await sign(key, msg);
  final pub = await toPublicKeyBytes(key);
  return SignedCallerAuth(
    callerPubkey: toHex(pub),
    callerSignature: toHex(sig),
    callerTsMs: ts,
    callerNonce: nonce,
    callerSigVersion: version,
  );
}

/// A contract call signed with an Ed25519 envelope.
class SignedContractCall {
  final String callerPubkey;
  final String callerSignature;
  final int callerTsMs;
  final int callerNonce;

  const SignedContractCall({
    required this.callerPubkey,
    required this.callerSignature,
    required this.callerTsMs,
    required this.callerNonce,
  });

  Map<String, Object?> toJson() => {
        'caller_pubkey': callerPubkey,
        'caller_signature': callerSignature,
        'caller_ts_ms': callerTsMs,
        'caller_nonce': callerNonce,
      };
}

/// Sign a contract call with an HD key (Ed25519 envelope).
Future<SignedContractCall> signContractCall(
  HdKey key,
  String contractSp,
  String method,
  String args,
  int nonce,
  BigInt chainId, {
  int? timestampMs,
}) async {
  final ts = timestampMs ?? DateTime.now().millisecondsSinceEpoch;
  final msg = Uint8List.fromList(utf8.encode(
    contractCallSigningMessage(contractSp, method, args, ts, nonce, chainId),
  ));
  final sig = await sign(key, msg);
  final pub = await toPublicKeyBytes(key);
  return SignedContractCall(
    callerPubkey: toHex(pub),
    callerSignature: toHex(sig),
    callerTsMs: ts,
    callerNonce: nonce,
  );
}

// ── MPC (threshold) signing ──────────────────────────────────────────────────

/// Sign a transfer with an MPC signer (same [SignedTx] shape as single-key).
Future<SignedTx> signTransactionWithMpc(
  MpcSignerLike signer,
  String from,
  String to,
  BigInt amount,
  BigInt nonce,
) =>
    signer.signTransaction(from, to, amount, nonce);

/// Sign a contract call with an MPC signer.
Future<SignedContractCall> signContractCallWithMpc(
  MpcSignerLike signer,
  String contractSp,
  String method,
  String args,
  int nonce,
  Object chainId,
) =>
    signer.signContractCall(contractSp, method, args, nonce, chainId);

/// Structural interface [MpcSigner] satisfies (avoids a circular import).
abstract class MpcSignerLike {
  Future<SignedTx> signTransaction(
      String from, String to, BigInt amount, BigInt nonce);
  Future<SignedContractCall> signContractCall(
      String contractSp, String method, String args, int nonce, Object chainId);
}

/// Sign a contract call using a string signing function (e.g. TriWallet
/// signMessage). The signFn receives the message string and returns a hex-encoded
/// signature.
Future<SignedContractCall> signContractCallWithWallet(
  Future<String> Function(String message) signFn,
  String pubkeyHex,
  String contractSp,
  String method,
  String args,
  int nonce,
  Object chainId, {
  int? timestampMs,
}) async {
  final ts = timestampMs ?? DateTime.now().millisecondsSinceEpoch;
  final msg = contractCallSigningMessage(contractSp, method, args, ts, nonce,
      chainId is BigInt ? chainId : BigInt.parse('$chainId'));
  final sigHex = await signFn(msg);
  return SignedContractCall(
    callerPubkey: pubkeyHex,
    callerSignature: sigHex.startsWith('0x') ? sigHex.substring(2) : sigHex,
    callerTsMs: ts,
    callerNonce: nonce,
  );
}

/// MPC signer — a FROST threshold account (MPC.md §7.3).
/// Mirrors `sdk/ts/src/wallet-frost.ts`.
///
/// The client device holds share `D1`, but FROST mathematics is not implemented
/// here. [FrostDeviceBackend] is the seam for an audited implementation; without
/// a backend, round participation and raw message signing fail closed with
/// `BACKEND_UNAVAILABLE`.
library;

import 'dart:typed_data';

import 'package:blake3_dart/blake3_dart.dart';

import 'base58.dart';
import 'bytes.dart';
import 'domain.dart';
import 'mpc_backup.dart';
import 'mpc_bytes.dart';
import 'mpc_client.dart';
import 'mpc_envelope.dart';
import 'mpc_types.dart';
import 'mpc_webauthn.dart';
import 'wallet_slip0010.dart';
import 'wallet_transaction.dart';

/// Audited FROST implementation for the device share.
abstract class FrostDeviceBackend {
  String get kind;

  /// Round 1: a nonce commitment for this signing session.
  Future<Uint8List> commit(String sessionId, Uint8List preimage);

  /// Round 2: this share's partial signature over [preimage].
  Future<Uint8List> sign(
      String sessionId, Uint8List preimage, List<Uint8List> commitments);

  /// Optional direct message signing (used by `signMessage`).
  Future<Uint8List> signMessage(Uint8List message);
}

/// Fail-closed backend used when no audited FROST implementation is present.
class UnavailableDeviceBackend implements FrostDeviceBackend {
  @override
  String get kind => 'unavailable';

  @override
  Future<Uint8List> commit(String sessionId, Uint8List preimage) async {
    mpcFail(
        'BACKEND_UNAVAILABLE', 'no audited device FROST backend is configured');
  }

  @override
  Future<Uint8List> sign(
      String sessionId, Uint8List preimage, List<Uint8List> commitments) async {
    mpcFail(
        'BACKEND_UNAVAILABLE', 'no audited device FROST backend is configured');
  }

  @override
  Future<Uint8List> signMessage(Uint8List message) async {
    mpcFail(
        'BACKEND_UNAVAILABLE', 'no audited device FROST backend is configured');
  }
}

class MpcSignerConfig {
  /// `.sp` account controlled by the group key.
  final String account;

  /// 32-byte FROST group public key, hex.
  final String groupPubkeyHex;

  /// On-chain policy id (`group:<id>` or an alias).
  final String policyId;
  final MpcClient client;
  final BigInt? chainId;

  /// Bound dApp origin presented to policy.
  final String? dappOrigin;
  final int? role;
  final String? purpose;

  /// Audited device FROST backend. Required only for round participation.
  final FrostDeviceBackend? device;
  final int Function()? now;
  final Duration? requestTtl;

  const MpcSignerConfig({
    required this.account,
    required this.groupPubkeyHex,
    required this.policyId,
    required this.client,
    this.chainId,
    this.dappOrigin,
    this.role,
    this.purpose,
    this.device,
    this.now,
    this.requestTtl,
  });
}

const Duration _defaultRequestTtl = Duration(minutes: 5);
const int _signatureBytes = 64;

class MpcSigner implements MpcSignerLike {
  final MpcSignerConfig _cfg;
  final int Function() _now;

  MpcSigner(this._cfg)
      : _now = _cfg.now ?? (() => DateTime.now().millisecondsSinceEpoch) {
    if (!isValidAddress(_cfg.account)) {
      mpcFail('INVALID_ENVELOPE', 'account must be a .sp address');
    }
    if (!RegExp(r'^[0-9a-fA-F]{64}$').hasMatch(_cfg.groupPubkeyHex)) {
      mpcFail('INVALID_ENVELOPE', 'groupPubkeyHex must be 32 bytes of hex');
    }
    if (!_addressMatchesGroupKey(_cfg.account, _cfg.groupPubkeyHex)) {
      mpcFail('BINDING_MISMATCH',
          'account is not the address of the group public key');
    }
  }

  String get accountKind => accountKindThresholdKey;
  String get pubkeyHex => _cfg.groupPubkeyHex.toLowerCase();
  String get address => _cfg.account;

  /// Round 1 participation for a client-held share.
  Future<Uint8List> signRound1(Uint8List preimage,
          {String sessionId = 'local'}) =>
      _device().commit(sessionId, preimage);

  /// Round 2 participation for a client-held share.
  Future<Uint8List> signRound2(
    Uint8List preimage,
    List<Uint8List> commitments, {
    String sessionId = 'local',
  }) =>
      _device().sign(sessionId, preimage, commitments);

  @override
  Future<SignedTx> signTransaction(
      String from, String to, BigInt amount, BigInt nonce) async {
    _assertFrom(from);
    final envelope =
        transferEnvelope(from, to, amount, nonce, defaults: _defaults());
    final result = await _run(envelope);
    return SignedTx(
      from: from,
      to: to,
      amount: amount,
      nonce: nonce,
      signature: toHex(mpcBase64ToBytes(result.signature)),
      pubkey: pubkeyHex,
      sigVersion: 2,
    );
  }

  @override
  Future<SignedContractCall> signContractCall(
    String contractSp,
    String method,
    String args,
    int nonce,
    Object chainId,
  ) async {
    final timestampMs = _now();
    final principal = issuerIdFromPublicKey(fromHex(pubkeyHex));
    final envelope = contractCallEnvelope(
      address,
      contractSp,
      method,
      args,
      principal,
      timestampMs,
      BigInt.from(nonce),
      defaults: _defaults(chainId: BigInt.parse('$chainId')),
    );
    final result = await _run(envelope);
    return SignedContractCall(
      callerPubkey: pubkeyHex,
      callerSignature: toHex(mpcBase64ToBytes(result.signature)),
      callerTsMs: timestampMs,
      callerNonce: nonce,
    );
  }

  Future<Uint8List> signMessage(Uint8List message) async {
    final device = _cfg.device;
    if (device == null) {
      mpcFail('BACKEND_UNAVAILABLE',
          'MPC message signing requires a device FROST backend (raw messages are not an envelope kind)');
    }
    final sig = await device.signMessage(ownBytes(message));
    if (sig.length != _signatureBytes) {
      mpcFail(
          'SIGNATURE_INVALID', 'signature is ${sig.length} bytes, expected 64');
    }
    return sig;
  }

  /// Sign a fully-built envelope.
  Future<SignResult> signEnvelope(SignRequestEnvelope request) async {
    if (request.account != address) {
      mpcFail(
          'BINDING_MISMATCH', "envelope account is not this signer's account");
    }
    return _run(request);
  }

  Future<SignResult> _run(SignRequestEnvelope envelope) async {
    final result = await _cfg.client.sign(envelope, _auth());
    if (result.account != address) {
      mpcFail('BINDING_MISMATCH', 'coordinator signed a different account');
    }
    return result;
  }

  EnvelopeDefaults _defaults({BigInt? chainId}) => EnvelopeDefaults(
        chainId: chainId ?? _cfg.chainId,
        dappOrigin: _cfg.dappOrigin ?? 'unspecified',
        policyId: _cfg.policyId,
        purpose: _cfg.purpose ?? 'mpc_request',
        expiresAtMs:
            _now() + (_cfg.requestTtl ?? _defaultRequestTtl).inMilliseconds,
      );

  MpcCallerAuth _auth() => MpcCallerAuth(
        role: _cfg.role ?? 0,
        dappOrigin: _cfg.dappOrigin ?? 'unspecified',
      );

  void _assertFrom(String from) {
    if (from != address) {
      mpcFail('BINDING_MISMATCH',
          'transfer `from` must be the MPC account address');
    }
  }

  FrostDeviceBackend _device() {
    final device = _cfg.device;
    if (device == null) {
      mpcFail('BACKEND_UNAVAILABLE',
          'no audited device FROST backend is configured');
    }
    return device;
  }
}

MpcSigner createMpcSigner(MpcSignerConfig cfg) => MpcSigner(cfg);

/// Seal the client share for storage.
Future<SealedClientShare> sealClientShare(
  Uint8List share,
  Uint8List key,
  ShareBackupMeta meta,
  Uint8List prfSalt,
  Uint8List credentialId,
) async {
  final blob = await sealBytes(share, key, shareAad(meta));
  return SealedClientShare(
    blob: blob,
    account: meta.account,
    groupPubkeyHex: meta.groupPubkeyHex.toLowerCase(),
    policyId: meta.policyId,
    prfSalt: mpcBytesToBase64(prfSalt),
    credentialId: mpcBytesToBase64(credentialId),
  );
}

// ── Address derivation (mirror `services/mpc/proto/address.ts`) ──────────────

bool _addressMatchesGroupKey(String account, String groupPubkeyHex) {
  final pubkey = fromHex(groupPubkeyHex);
  final body = account.endsWith('.sp')
      ? account.substring(0, account.length - 3)
      : account;
  if (body.length == 12) {
    final digest = blake3(pubkey);
    return base58Encode(digest.sublist(0, 10)).substring(0, 12) == body;
  }
  if (body.length == 22) {
    return pubkeyToAddressV2(pubkey).replaceAll(RegExp(r'\.sp$'), '') == body;
  }
  return false;
}

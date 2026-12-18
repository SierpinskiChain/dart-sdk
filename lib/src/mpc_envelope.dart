/// MPC request envelopes and binding — mirrors `sdk/ts/src/mpc-envelope.ts`.
///
/// The client builds the envelope locally and computes `binding.tx_hash` from
/// the unsigned transaction fields. The coordinator and every signer recompute
/// the same hash and reject a mismatch.
library;

import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:blake3_dart/blake3_dart.dart';

import 'bytes.dart';
import 'domain.dart';
import 'mpc_types.dart';

/// Defaults applied when building an envelope.
class EnvelopeDefaults {
  final String? requestId;
  final BigInt? chainId;
  final String? purpose;
  final String? dappOrigin;
  final String? policyId;
  final int? expiresAtMs;
  final RequestThreshold? threshold;
  final Map<String, Object?>? rounds;

  const EnvelopeDefaults({
    this.requestId,
    this.chainId,
    this.purpose,
    this.dappOrigin,
    this.policyId,
    this.expiresAtMs,
    this.threshold,
    this.rounds,
  });
}

BigInt _big(String value) => BigInt.parse(value);

/// The exact bytes an MPC signature covers for this envelope.
Uint8List envelopePreimage(SignRequestEnvelope envelope) {
  final p = envelope.payload;
  switch (envelope.kind) {
    case 'transfer':
      final t = p as TransferPayload;
      return transferPreimage(
          _big(t.chainId), t.from, t.to, _big(t.amount), _big(t.nonce));
    case 'token_transfer':
      final t = p as TokenTransferPayload;
      return tokenTransferPreimage(_big(t.chainId), t.from, t.tokenSymbol, t.to,
          _big(t.amount), _big(t.nonce));
    case 'contract_call':
      final c = p as ContractCallPayload;
      return Uint8List.fromList(utf8.encode(
          'spc-contract-call-v1|${c.chainId}|${c.contractSp}|${c.method}|${c.args}|${c.timestampMs}|${c.nonce}'));
    case 'treasury_exec':
      final t = p as TreasuryExecPayload;
      final data = (t.data != null && t.data!.isNotEmpty)
          ? fromHex(t.data!)
          : Uint8List(0);
      return mpcThresholdPreimage(_big(t.chainId), _big(t.accountId),
          _big(t.txId), t.proposalType, data);
    default:
      throw ArgumentError('unknown envelope kind: ${envelope.kind}');
  }
}

/// Expected `binding.tx_hash` (lowercase hex).
String computeBindingHash(SignRequestEnvelope envelope) =>
    toHex(blake3(envelopePreimage(envelope)));

/// Fill `binding.tx_hash` in place and return the envelope.
SignRequestEnvelope withBinding(SignRequestEnvelope envelope) {
  envelope.binding.txHash = computeBindingHash(envelope);
  return envelope;
}

/// Client-side guard: refuse to send an envelope whose declared hash is wrong.
void assertClientBinding(SignRequestEnvelope envelope) {
  final expected = computeBindingHash(envelope);
  if (expected != envelope.binding.txHash.toLowerCase()) {
    mpcFail(
        'BINDING_MISMATCH', 'envelope binding does not commit to the payload');
  }
}

// ── Builders ─────────────────────────────────────────────────────────────────

SignRequestEnvelope transferEnvelope(
  String from,
  String to,
  BigInt amount,
  BigInt nonce, {
  EnvelopeDefaults defaults = const EnvelopeDefaults(),
}) {
  return _finish(
    'transfer',
    from,
    TransferPayload(
      chainId: _chainId(defaults),
      from: from,
      to: to,
      amount: amount.toString(),
      nonce: nonce.toString(),
    ),
    nonce,
    defaults,
  );
}

SignRequestEnvelope tokenTransferEnvelope(
  String from,
  String tokenSymbol,
  String to,
  BigInt amount,
  BigInt nonce, {
  EnvelopeDefaults defaults = const EnvelopeDefaults(),
}) {
  return _finish(
    'token_transfer',
    from,
    TokenTransferPayload(
      chainId: _chainId(defaults),
      from: from,
      tokenSymbol: tokenSymbol,
      to: to,
      amount: amount.toString(),
      nonce: nonce.toString(),
    ),
    nonce,
    defaults,
  );
}

SignRequestEnvelope contractCallEnvelope(
  String from,
  String contractSp,
  String method,
  String args,
  BigInt principal,
  Object timestampMs,
  BigInt nonce, {
  EnvelopeDefaults defaults = const EnvelopeDefaults(),
}) {
  return _finish(
    'contract_call',
    from,
    ContractCallPayload(
      chainId: _chainId(defaults),
      contractSp: contractSp,
      method: method,
      args: args,
      principal: principal.toString(),
      timestampMs:
          '${timestampMs is BigInt ? timestampMs : BigInt.from(timestampMs as int)}',
      nonce: nonce.toString(),
    ),
    nonce,
    defaults,
  );
}

SignRequestEnvelope treasuryExecEnvelope(
  String account,
  BigInt accountId,
  BigInt txId,
  int proposalType,
  String? dataHex, {
  EnvelopeDefaults defaults = const EnvelopeDefaults(),
}) {
  return _finish(
    'treasury_exec',
    account,
    TreasuryExecPayload(
      chainId: _chainId(defaults),
      accountId: accountId.toString(),
      txId: txId.toString(),
      proposalType: proposalType,
      data: (dataHex == null || dataHex.isEmpty) ? null : dataHex.toLowerCase(),
    ),
    txId,
    defaults,
  );
}

// ── Helpers ──────────────────────────────────────────────────────────────────

SignRequestEnvelope _finish(
  String kind,
  String account,
  Object payload,
  BigInt nonce,
  EnvelopeDefaults defaults,
) {
  final expiresAtMs = defaults.expiresAtMs ??
      DateTime.now().millisecondsSinceEpoch + 5 * 60 * 1000;
  final envelope = SignRequestEnvelope(
    requestId: defaults.requestId ?? randomRequestId(),
    account: account,
    kind: kind,
    binding: SignBinding(
        txHash: '', nonce: nonce.toString(), expiresAtMs: expiresAtMs),
    purpose: defaults.purpose ?? 'mpc_request',
    dappOrigin: defaults.dappOrigin ?? 'unspecified',
    policyId: defaults.policyId ?? '',
    payload: payload,
    threshold: defaults.threshold,
    rounds: defaults.rounds,
  );
  return withBinding(envelope);
}

String _chainId(EnvelopeDefaults defaults) =>
    (defaults.chainId ?? BigInt.one).toString();

final Random _uuidRng = Random.secure();

/// `request_id` must match `[A-Za-z0-9._:-]+` (see the service parser).
String randomRequestId() {
  final bytes = Uint8List(16);
  for (var i = 0; i < 16; i++) {
    bytes[i] = _uuidRng.nextInt(256);
  }
  final hex = toHex(bytes);
  final uuid =
      '${hex.substring(0, 8)}-${hex.substring(8, 12)}-${hex.substring(12, 16)}-${hex.substring(16, 20)}-${hex.substring(20)}';
  return 'mpc-$uuid';
}

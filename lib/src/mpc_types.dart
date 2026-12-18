/// MPC types and typed errors — mirrors `sdk/ts/src/mpc-types.ts`.
///
/// The coordinator returns a stable code on every failure, so wallets branch on
/// [MpcError.code] instead of matching strings.
library;

// ── Errors ───────────────────────────────────────────────────────────────────

const List<String> mpcErrorCodes = [
  // Envelope / binding
  'INVALID_ENVELOPE',
  'INVALID_THRESHOLD',
  'REQUEST_EXPIRED',
  'REQUEST_REPLAY',
  'REQUEST_IN_FLIGHT',
  'BINDING_MISMATCH',
  // Policy
  'POLICY_DENIED',
  'POLICY_NOT_FOUND',
  'AMOUNT_EXCEEDS_LIMIT',
  'DAILY_LIMIT_EXCEEDED',
  'DESTINATION_NOT_ALLOWED',
  'UNAUTHORIZED',
  // Sessions
  'SESSION_NOT_FOUND',
  'SESSION_EXPIRED',
  'SESSION_CONSUMED',
  'SESSION_NOT_APPROVED',
  'ALREADY_APPROVED',
  'INSUFFICIENT_SIGNERS',
  // Recovery
  'RECOVERY_NOT_FOUND',
  'RECOVERY_NOT_ELIGIBLE',
  'RECOVERY_COOLING',
  'RECOVERY_ALREADY_APPROVED',
  'RECOVERY_COMPLETED',
  // Rounds
  'ROUND_TIMEOUT',
  'ROUND_ABORTED',
  'SIGNER_REJECTED',
  'BAD_COMMITMENT',
  'BAD_PARTIAL',
  'AGGREGATION_FAILED',
  'SIGNATURE_INVALID',
  // Infrastructure
  'BACKEND_UNAVAILABLE',
  'UPSTREAM_UNAVAILABLE',
  'RATE_LIMITED',
  'INTERNAL',
];

const Map<String, int> mpcErrorStatus = {
  'INVALID_ENVELOPE': 400,
  'INVALID_THRESHOLD': 400,
  'REQUEST_EXPIRED': 410,
  'REQUEST_REPLAY': 409,
  'REQUEST_IN_FLIGHT': 409,
  'BINDING_MISMATCH': 400,
  'POLICY_DENIED': 403,
  'POLICY_NOT_FOUND': 403,
  'AMOUNT_EXCEEDS_LIMIT': 403,
  'DAILY_LIMIT_EXCEEDED': 403,
  'DESTINATION_NOT_ALLOWED': 403,
  'UNAUTHORIZED': 401,
  'SESSION_NOT_FOUND': 404,
  'SESSION_EXPIRED': 410,
  'SESSION_CONSUMED': 409,
  'SESSION_NOT_APPROVED': 403,
  'ALREADY_APPROVED': 409,
  'INSUFFICIENT_SIGNERS': 409,
  'RECOVERY_NOT_FOUND': 404,
  'RECOVERY_NOT_ELIGIBLE': 403,
  'RECOVERY_COOLING': 403,
  'RECOVERY_ALREADY_APPROVED': 409,
  'RECOVERY_COMPLETED': 410,
  'ROUND_TIMEOUT': 504,
  'ROUND_ABORTED': 409,
  'SIGNER_REJECTED': 403,
  'BAD_COMMITMENT': 400,
  'BAD_PARTIAL': 400,
  'AGGREGATION_FAILED': 500,
  'SIGNATURE_INVALID': 500,
  'BACKEND_UNAVAILABLE': 503,
  'UPSTREAM_UNAVAILABLE': 503,
  'RATE_LIMITED': 429,
  'INTERNAL': 500,
};

final Set<String> _errorSet = mpcErrorCodes.toSet();

class MpcError implements Exception {
  final String code;
  final String message;
  final String? detail;

  const MpcError(this.code, this.message, [this.detail]);

  int get status => mpcErrorStatus[code] ?? 500;

  Map<String, Object?> toJson() => detail == null
      ? {'code': code, 'message': message}
      : {'code': code, 'message': message, 'detail': detail};

  @override
  String toString() => 'MpcError($code): $message';
}

bool isMpcError(Object? value) => value is MpcError;

/// Normalise an unknown thrown value into an [MpcError].
MpcError asMpcError(Object value) {
  if (value is MpcError) return value;
  return MpcError('INTERNAL', '$value');
}

/// Fail closed with a typed code.
Never mpcFail(String code, String message, [String? detail]) =>
    throw MpcError(code, message, detail);

/// Coerce an arbitrary server code into the known vocabulary.
String normalizeMpcErrorCode(Object? raw) {
  if (raw is String && _errorSet.contains(raw)) return raw;
  return 'INTERNAL';
}

// ── Domain constants ─────────────────────────────────────────────────────────

const List<String> mpcSignKinds = [
  'transfer',
  'token_transfer',
  'contract_call',
  'treasury_exec',
];

const List<String> mpcStepUpModes = ['none', 'biometric', 'quorum'];

const int maxSigners = 32;

// ── Domain types ─────────────────────────────────────────────────────────────

class TransferPayload {
  final String chainId;
  final String from;
  final String to;
  final String amount;
  final String nonce;

  const TransferPayload({
    required this.chainId,
    required this.from,
    required this.to,
    required this.amount,
    required this.nonce,
  });

  Map<String, Object?> toJson() => {
        'chain_id': chainId,
        'from': from,
        'to': to,
        'amount': amount,
        'nonce': nonce,
      };
}

class TokenTransferPayload {
  final String chainId;
  final String from;
  final String tokenSymbol;
  final String to;
  final String amount;
  final String nonce;

  const TokenTransferPayload({
    required this.chainId,
    required this.from,
    required this.tokenSymbol,
    required this.to,
    required this.amount,
    required this.nonce,
  });

  Map<String, Object?> toJson() => {
        'chain_id': chainId,
        'from': from,
        'token_symbol': tokenSymbol,
        'to': to,
        'amount': amount,
        'nonce': nonce,
      };
}

class ContractCallPayload {
  final String chainId;
  final String contractSp;
  final String method;
  final String args;
  final String principal;
  final String timestampMs;
  final String nonce;

  const ContractCallPayload({
    required this.chainId,
    required this.contractSp,
    required this.method,
    required this.args,
    required this.principal,
    required this.timestampMs,
    required this.nonce,
  });

  Map<String, Object?> toJson() => {
        'chain_id': chainId,
        'contract_sp': contractSp,
        'method': method,
        'args': args,
        'principal': principal,
        'timestamp_ms': timestampMs,
        'nonce': nonce,
      };
}

class TreasuryExecPayload {
  final String chainId;
  final String accountId;
  final String txId;
  final int proposalType;
  final String? data;

  const TreasuryExecPayload({
    required this.chainId,
    required this.accountId,
    required this.txId,
    required this.proposalType,
    this.data,
  });

  Map<String, Object?> toJson() => {
        'chain_id': chainId,
        'account_id': accountId,
        'tx_id': txId,
        'proposal_type': proposalType,
        if (data != null) 'data': data,
      };
}

/// A payload is one of the four payload classes; kept as `Map`-like JSON via
/// [payloadToJson].
Object payloadToJson(Object payload) {
  if (payload is TransferPayload) return payload.toJson();
  if (payload is TokenTransferPayload) return payload.toJson();
  if (payload is ContractCallPayload) return payload.toJson();
  if (payload is TreasuryExecPayload) return payload.toJson();
  if (payload is Map<String, Object?>) return payload;
  throw ArgumentError('unknown sign payload: $payload');
}

class SignBinding {
  /// `blake3(preimage)` — the coordinator recomputes and never trusts it.
  String txHash;
  final String nonce;
  final int expiresAtMs;

  SignBinding({
    required this.txHash,
    required this.nonce,
    required this.expiresAtMs,
  });

  Map<String, Object?> toJson() => {
        'tx_hash': txHash,
        'nonce': nonce,
        'expires_at_ms': expiresAtMs,
      };
}

class SessionClaim {
  final String sessionToken;
  final bool autoApprove;
  final String stepUp;
  final String deviceAttestation;

  const SessionClaim({
    required this.sessionToken,
    required this.autoApprove,
    required this.stepUp,
    required this.deviceAttestation,
  });

  Map<String, Object?> toJson() => {
        'session_token': sessionToken,
        'auto_approve': autoApprove,
        'step_up': stepUp,
        'device_attestation': deviceAttestation,
      };
}

class RequestThreshold {
  final int t;
  final int n;
  const RequestThreshold({required this.t, required this.n});
  Map<String, Object?> toJson() => {'t': t, 'n': n};
}

class SignRequestEnvelope {
  final String requestId;
  final String account;
  final String kind;
  final SignBinding binding;
  final String purpose;
  final String dappOrigin;
  final String policyId;
  final Object
      payload; // TransferPayload | TokenTransferPayload | ContractCallPayload | TreasuryExecPayload
  SessionClaim? session;
  final RequestThreshold? threshold;
  final Map<String, Object?>? rounds;

  SignRequestEnvelope({
    required this.requestId,
    required this.account,
    required this.kind,
    required this.binding,
    required this.purpose,
    required this.dappOrigin,
    required this.policyId,
    required this.payload,
    this.session,
    this.threshold,
    this.rounds,
  });

  Map<String, Object?> toJson() => {
        'request_id': requestId,
        'account': account,
        'kind': kind,
        'binding': binding.toJson(),
        'purpose': purpose,
        'dapp_origin': dappOrigin,
        'policy_id': policyId,
        'payload': payloadToJson(payload),
        if (session != null) 'session': session!.toJson(),
        if (threshold != null) 'threshold': threshold!.toJson(),
        if (rounds != null) 'rounds': rounds,
      };

  /// Deep-ish copy with a fresh binding object so [withBinding] does not mutate
  /// the shared envelope.
  SignRequestEnvelope copyWith({SessionClaim? session}) => SignRequestEnvelope(
        requestId: requestId,
        account: account,
        kind: kind,
        binding: SignBinding(
            txHash: binding.txHash,
            nonce: binding.nonce,
            expiresAtMs: binding.expiresAtMs),
        purpose: purpose,
        dappOrigin: dappOrigin,
        policyId: policyId,
        payload: payload,
        session: session ?? this.session,
        threshold: threshold,
        rounds: rounds,
      );
}

class SignResult {
  final String requestId;
  final String account;
  final String txHash;

  /// 64-byte Ed25519 aggregate, base64.
  final String signature;
  final String sessionId;
  final bool autoApproved;
  final int requestedAtMs;
  final int completedAtMs;

  const SignResult({
    required this.requestId,
    required this.account,
    required this.txHash,
    required this.signature,
    required this.sessionId,
    required this.autoApproved,
    required this.requestedAtMs,
    required this.completedAtMs,
  });

  factory SignResult.fromJson(Map<String, dynamic> m) => SignResult(
        requestId: '${m['request_id'] ?? ''}',
        account: '${m['account'] ?? ''}',
        txHash: '${m['tx_hash'] ?? ''}',
        signature: '${m['signature'] ?? ''}',
        sessionId: '${m['session_id'] ?? ''}',
        autoApproved: m['auto_approved'] == true,
        requestedAtMs: int.tryParse('${m['requested_at_ms'] ?? 0}') ?? 0,
        completedAtMs: int.tryParse('${m['completed_at_ms'] ?? 0}') ?? 0,
      );
}

/// How a wallet account is controlled.
const String accountKindLocal = 'local';
const String accountKindThresholdKey = 'threshold_key';

class MpcAccount {
  /// `.sp` address derived from the group public key.
  final String account;

  /// 32-byte FROST group public key, lowercase hex.
  final String groupPubkeyHex;

  /// On-chain policy this account signs under (`group:<id>` or an alias).
  final String policyId;
  final String stepUp;
  final String accountKind;

  const MpcAccount({
    required this.account,
    required this.groupPubkeyHex,
    required this.policyId,
    required this.stepUp,
    this.accountKind = accountKindThresholdKey,
  });
}

class MpcSession {
  /// Opaque bearer token handed to the coordinator. Never persisted.
  final String token;
  final int expiresAtMs;
  final bool autoApprove;
  final String stepUp;
  final String deviceAttestation;

  const MpcSession({
    required this.token,
    required this.expiresAtMs,
    required this.autoApprove,
    required this.stepUp,
    required this.deviceAttestation,
  });

  MpcSession copyWith({String? stepUp}) => MpcSession(
        token: token,
        expiresAtMs: expiresAtMs,
        autoApprove: autoApprove,
        stepUp: stepUp ?? this.stepUp,
        deviceAttestation: deviceAttestation,
      );
}

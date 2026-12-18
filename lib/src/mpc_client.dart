/// Coordinator transport + client-side session book (MPC.md §7.3).
/// Mirrors `sdk/ts/src/mpc-client.ts`.
library;

import 'dart:async';
import 'dart:convert';

import 'package:http/http.dart' as http;

import 'mpc_bytes.dart';
import 'mpc_envelope.dart';
import 'mpc_types.dart';

/// Configuration for [MpcClient].
class MpcClientConfig {
  /// Coordinator base URL, e.g. `https://mpc.bank.example`.
  final String coordinatorUrl;

  /// Bearer token issued by the bank/IdP for this device.
  final String authToken;
  final Duration timeout;
  final int Function()? now;
  final String deviceAttestation;

  /// Default session lifetime (15 minutes).
  final Duration sessionTtl;

  const MpcClientConfig({
    required this.coordinatorUrl,
    required this.authToken,
    this.timeout = const Duration(seconds: 10),
    this.now,
    this.deviceAttestation = 'webauthn',
    this.sessionTtl = const Duration(minutes: 15),
  });
}

class MpcCallerAuth {
  /// Role presented to the policy engine (`required_role`).
  final int? role;

  /// dApp origin; the coordinator hashes this for the bound-origin check.
  final String dappOrigin;

  /// Optional Merkle allowlist proof material.
  final List<String>? allowlistProof;
  final int? allowlistIndex;

  const MpcCallerAuth({
    this.role,
    required this.dappOrigin,
    this.allowlistProof,
    this.allowlistIndex,
  });
}

class OpenSessionOptions {
  final bool? autoApprove;
  final String? stepUp;
  final Duration? ttl;
  final String? deviceAttestation;

  const OpenSessionOptions({
    this.autoApprove,
    this.stepUp,
    this.ttl,
    this.deviceAttestation,
  });
}

typedef StepUpHandler = Future<void> Function(String mode);

class CoordinatorHealth {
  final bool ok;
  final String backend;
  const CoordinatorHealth({required this.ok, required this.backend});
}

const int _signatureBytes = 64;

class MpcClient {
  late String _url;
  late String _token;
  final http.Client _http;
  late Duration _timeout;
  late int Function() _now;
  late String _deviceAttestation;
  late Duration _sessionTtl;
  MpcSession? _session;

  MpcClient(MpcClientConfig config, {http.Client? httpClient})
      : _http = httpClient ?? http.Client() {
    if (config.coordinatorUrl.isEmpty) {
      mpcFail('INVALID_ENVELOPE', 'coordinatorUrl is required');
    }
    if (config.authToken.isEmpty) {
      mpcFail('UNAUTHORIZED', 'authToken is required');
    }
    _url = config.coordinatorUrl.replaceAll(RegExp(r'/+$'), '');
    _token = config.authToken;
    _timeout = config.timeout;
    _now = config.now ?? (() => DateTime.now().millisecondsSinceEpoch);
    _deviceAttestation = config.deviceAttestation;
    _sessionTtl = config.sessionTtl;
  }

  /// The live session, or `null` when closed/expired.
  MpcSession? get session {
    final s = _session;
    if (s != null && s.expiresAtMs <= _now()) {
      _session = null;
    }
    return _session;
  }

  /// Open an in-memory session. The token is never persisted.
  MpcSession openSession(
      [OpenSessionOptions opts = const OpenSessionOptions()]) {
    final session = MpcSession(
      token: mpcBytesToBase64Url(mpcRandomBytes(32)),
      expiresAtMs: _now() + (opts.ttl ?? _sessionTtl).inMilliseconds,
      autoApprove: opts.autoApprove ?? true,
      stepUp: opts.stepUp ?? 'none',
      deviceAttestation: opts.deviceAttestation ?? _deviceAttestation,
    );
    _session = session;
    return session;
  }

  /// Drop the token.
  void closeSession() {
    _session = null;
  }

  /// Run the local approval step (biometric / passcode).
  Future<void> requestStepUp(
      [String mode = 'biometric', StepUpHandler? handler]) async {
    if (mode == 'none') return;
    if (handler == null) {
      mpcFail('SESSION_NOT_APPROVED',
          "step-up '$mode' requires an approval handler");
    }
    try {
      await handler(mode);
    } on MpcError {
      rethrow;
    } catch (err) {
      mpcFail('SESSION_NOT_APPROVED', 'step-up was not completed', '$err');
    }
    if (_session != null) {
      _session = _session!.copyWith(stepUp: mode);
    }
  }

  /// Sign one envelope. `request_id` is the idempotency key.
  Future<SignResult> sign(
      SignRequestEnvelope request, MpcCallerAuth auth) async {
    assertClientBinding(request);
    final expectedHash = computeBindingHash(request);

    final withSession = request.copyWith();
    final current = session;
    if (withSession.session == null && current != null) {
      withSession.session = SessionClaim(
        sessionToken: current.token,
        autoApprove: current.autoApprove,
        stepUp: current.stepUp,
        deviceAttestation: current.deviceAttestation,
      );
    }

    final body = {
      'request': withSession.toJson(),
      'auth': _authBody(auth),
    };

    final raw = await _request(
      '/v1/sign',
      method: 'POST',
      body: jsonEncode(body),
      idempotencyKey: request.requestId,
    );
    final res = SignResult.fromJson(raw);

    if (res.account != request.account) {
      mpcFail('BINDING_MISMATCH', 'coordinator signed a different account');
    }
    if (res.txHash != expectedHash) {
      mpcFail('BINDING_MISMATCH',
          'coordinator returned a signature for a different binding');
    }
    if (mpcBase64ToBytes(res.signature).length != _signatureBytes) {
      mpcFail(
          'SIGNATURE_INVALID', 'coordinator returned a malformed signature');
    }
    return res;
  }

  /// Coordinator liveness + which FROST backend it is using.
  Future<CoordinatorHealth> health() async {
    final res = await _request('/v1/health', method: 'GET');
    return CoordinatorHealth(
      ok: res['ok'] == true,
      backend: res['backend'] is String ? res['backend'] as String : 'unknown',
    );
  }

  // ── Transport ──────────────────────────────────────────────────────────────

  Future<Map<String, dynamic>> _request(
    String path, {
    required String method,
    String? body,
    String? idempotencyKey,
  }) async {
    final headers = <String, String>{'authorization': 'Bearer $_token'};
    if (body != null) headers['content-type'] = 'application/json';
    if (idempotencyKey != null && idempotencyKey.isNotEmpty) {
      headers['idempotency-key'] = idempotencyKey;
    }
    http.Response res;
    try {
      final uri = Uri.parse('$_url$path');
      res = method == 'GET'
          ? await _http.get(uri, headers: headers).timeout(_timeout)
          : await _http
              .post(uri, headers: headers, body: body)
              .timeout(_timeout);
    } on TimeoutException {
      mpcFail('ROUND_TIMEOUT', 'coordinator request timed out');
    } catch (err) {
      mpcFail('UPSTREAM_UNAVAILABLE', 'coordinator is unreachable', '$err');
    }
    Map<String, dynamic>? json;
    try {
      final decoded = jsonDecode(res.body);
      if (decoded is Map) json = Map<String, dynamic>.from(decoded);
    } catch (_) {
      json = null;
    }
    if (res.statusCode < 200 || res.statusCode >= 300) {
      throw _errorFromResponse(json, res.statusCode);
    }
    if (json == null) {
      mpcFail('INTERNAL', 'coordinator returned a non-object response');
    }
    return json;
  }
}

// ── Helpers ──────────────────────────────────────────────────────────────────

Map<String, Object?> _authBody(MpcCallerAuth auth) {
  final out = <String, Object?>{
    'role': auth.role ?? 0,
    'dapp_origin': auth.dappOrigin,
  };
  if (auth.allowlistProof != null && auth.allowlistProof!.isNotEmpty) {
    out['allowlist_proof'] = auth.allowlistProof;
  }
  if (auth.allowlistIndex != null) {
    out['allowlist_index'] = auth.allowlistIndex;
  }
  return out;
}

MpcError _errorFromResponse(Map<String, dynamic>? json, int status) {
  final raw = json?['error'];
  final err = raw is Map ? Map<String, dynamic>.from(raw) : <String, dynamic>{};
  var code = normalizeMpcErrorCode(err['code']);
  if (code == 'INTERNAL' && status == 401) code = 'UNAUTHORIZED';
  final message = err['message'] is String
      ? err['message'] as String
      : 'coordinator returned HTTP $status';
  final detail = err['detail'] is String ? err['detail'] as String : null;
  return MpcError(code, message, detail);
}

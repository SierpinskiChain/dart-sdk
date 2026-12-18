import 'dart:convert';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:sierpinskichain_sdk/sierpinskichain_sdk.dart';
import 'package:test/test.dart';

const groupPubkeyHex =
    '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f';
const groupAccount = '6twJ7NGdpFm73sgy4jbmtp.sp';
final mnemonic =
    entropyToMnemonic(Uint8List(16)..fillRange(0, 16, 7)).join(' ');
final otherMnemonic =
    entropyToMnemonic(Uint8List(16)..fillRange(0, 16, 9)).join(' ');

const transferKat =
    '5350432f76320101000000000000000f395a4a7133486278537661482e737019474c77667661487242347547524b5a776677327a746a2e7370e8030000000000000700000000000000';
const treasuryKat =
    '5350432f76320301000000000000002a00000000000000090000000000000001050068656c6c6f';

class _Call {
  final String url;
  final Map<String, dynamic> body;
  final Map<String, String> headers;
  _Call(this.url, this.body, this.headers);
}

({http.Client httpClient, List<_Call> calls}) _signingHttp(
    [Map<String, dynamic> overrides = const {}]) {
  final calls = <_Call>[];
  final mock = MockClient((req) async {
    final body = jsonDecode(req.body) as Map<String, dynamic>;
    final request = body['request'] as Map<String, dynamic>;
    calls.add(_Call(req.url.toString(), body, req.headers));
    final env = _envFromJson(request);
    return http.Response(
      jsonEncode({
        'request_id': request['request_id'],
        'account': request['account'],
        'tx_hash': computeBindingHash(env),
        'signature': base64.encode(Uint8List(64)),
        'session_id': 'sess-test',
        'auto_approved': true,
        'requested_at_ms': 1,
        'completed_at_ms': 2,
        ...overrides,
      }),
      200,
      headers: {'content-type': 'application/json'},
    );
  });
  return (httpClient: mock, calls: calls);
}

SignRequestEnvelope _envFromJson(Map<String, dynamic> m) {
  final binding = m['binding'] as Map<String, dynamic>;
  final kind = m['kind'] as String;
  final payloadMap = Map<String, dynamic>.from(m['payload'] as Map);
  Object payload;
  if (kind == 'transfer') {
    payload = TransferPayload(
      chainId: payloadMap['chain_id'] as String,
      from: payloadMap['from'] as String,
      to: payloadMap['to'] as String,
      amount: payloadMap['amount'] as String,
      nonce: payloadMap['nonce'] as String,
    );
  } else if (kind == 'token_transfer') {
    payload = TokenTransferPayload(
      chainId: payloadMap['chain_id'] as String,
      from: payloadMap['from'] as String,
      tokenSymbol: payloadMap['token_symbol'] as String,
      to: payloadMap['to'] as String,
      amount: payloadMap['amount'] as String,
      nonce: payloadMap['nonce'] as String,
    );
  } else if (kind == 'contract_call') {
    payload = ContractCallPayload(
      chainId: payloadMap['chain_id'] as String,
      contractSp: payloadMap['contract_sp'] as String,
      method: payloadMap['method'] as String,
      args: payloadMap['args'] as String,
      principal: payloadMap['principal'] as String,
      timestampMs: payloadMap['timestamp_ms'] as String,
      nonce: payloadMap['nonce'] as String,
    );
  } else {
    payload = TreasuryExecPayload(
      chainId: payloadMap['chain_id'] as String,
      accountId: payloadMap['account_id'] as String,
      txId: payloadMap['tx_id'] as String,
      proposalType: payloadMap['proposal_type'] as int,
      data: payloadMap['data'] as String?,
    );
  }
  return SignRequestEnvelope(
    requestId: m['request_id'] as String,
    account: m['account'] as String,
    kind: kind,
    binding: SignBinding(
      txHash: binding['tx_hash'] as String,
      nonce: binding['nonce'] as String,
      expiresAtMs: binding['expires_at_ms'] as int,
    ),
    purpose: m['purpose'] as String,
    dappOrigin: m['dapp_origin'] as String,
    policyId: m['policy_id'] as String,
    payload: payload,
  );
}

MpcClient _clientWith(http.Client httpClient, {int Function()? now}) =>
    MpcClient(
      MpcClientConfig(
        coordinatorUrl: 'https://mpc.test',
        authToken: 'bank-token',
        now: now ?? () => 1700000000000,
      ),
      httpClient: httpClient,
    );

Future<String> _codeOf(Future<Object?> fut) async {
  try {
    await fut;
  } on MpcError catch (e) {
    return e.code;
  }
  fail('expected MpcError');
}

void main() {
  group('mpc-types: error vocabulary', () {
    test('mirrors the coordinator codes and HTTP statuses', () {
      expect(mpcErrorCodes, contains('POLICY_DENIED'));
      expect(mpcErrorCodes, contains('BACKEND_UNAVAILABLE'));
      expect(const MpcError('POLICY_DENIED', 'no').status, 403);
      expect(const MpcError('ROUND_TIMEOUT', 'slow').status, 504);
    });

    test('unknown server codes normalise to INTERNAL', () {
      expect(normalizeMpcErrorCode('NOT_A_REAL_CODE'), 'INTERNAL');
      expect(normalizeMpcErrorCode('REQUEST_REPLAY'), 'REQUEST_REPLAY');
      expect(asMpcError(Exception('boom')).code, 'INTERNAL');
    });
  });

  group('mpc-envelope: binding matches the chain and service', () {
    test('transfer preimage equals the pinned vector', () {
      final env = transferEnvelope('9ZJq3HbxSvaH.sp',
          'GLwfvaHrB4uGRKZwfw2ztj.sp', BigInt.from(1000), BigInt.from(7),
          defaults: const EnvelopeDefaults(
              chainId: null, policyId: 'p', requestId: 'req-1'));
      // chainId defaults to 1n
      expect(toHex(envelopePreimage(env)), transferKat);
      expect(env.binding.txHash, computeBindingHash(env));
      expect(env.binding.txHash, matches(RegExp(r'^[0-9a-f]{64}$')));
    });

    test('treasury preimage equals the pinned mpcThreshold vector', () {
      final env = treasuryExecEnvelope(
        groupAccount,
        BigInt.from(42),
        BigInt.from(9),
        1,
        utf8
            .encode('hello')
            .map((b) => b.toRadixString(16).padLeft(2, '0'))
            .join(),
        defaults: const EnvelopeDefaults(policyId: 'p'),
      );
      expect(toHex(envelopePreimage(env)), treasuryKat);
    });

    test('contract_call signs the chain-bound bytes the node verifies', () {
      final env = contractCallEnvelope(
        groupAccount,
        'GLwfvaHrB4uGRKZwfw2ztj.sp',
        'transfer',
        'a=1',
        BigInt.from(100),
        1700000000000,
        BigInt.from(7),
        defaults: const EnvelopeDefaults(policyId: 'p'),
      );
      expect(utf8.decode(envelopePreimage(env)),
          'spc-contract-call-v1|1|GLwfvaHrB4uGRKZwfw2ztj.sp|transfer|a=1|1700000000000|7');
    });

    test('tampering the payload breaks the client-side binding', () {
      final env = transferEnvelope(groupAccount, 'GLwfvaHrB4uGRKZwfw2ztj.sp',
          BigInt.from(1000), BigInt.from(7),
          defaults: const EnvelopeDefaults(policyId: 'p'));
      final payload = env.payload as TransferPayload;
      env.payload; // unchanged, then simulate tamper by rebuilding with a different payload
      final tampered = SignRequestEnvelope(
        requestId: env.requestId,
        account: env.account,
        kind: env.kind,
        binding: SignBinding(
            txHash: env.binding.txHash,
            nonce: env.binding.nonce,
            expiresAtMs: env.binding.expiresAtMs),
        purpose: env.purpose,
        dappOrigin: env.dappOrigin,
        policyId: env.policyId,
        payload: TransferPayload(
            chainId: payload.chainId,
            from: payload.from,
            to: payload.to,
            amount: '999999',
            nonce: payload.nonce),
      );
      expect(() => assertClientBinding(tampered), throwsA(isA<MpcError>()));
      withBinding(tampered);
      expect(() => assertClientBinding(tampered), returnsNormally);
    });

    test('mpcThresholdPreimage is exported for treasury callers', () {
      expect(
          toHex(mpcThresholdPreimage(BigInt.one, BigInt.from(42),
              BigInt.from(9), 1, Uint8List.fromList(utf8.encode('hello')))),
          treasuryKat);
    });
  });

  group('mpc-client: session + transport', () {
    test('opens an in-memory session and attaches its claim to requests',
        () async {
      final h = _signingHttp();
      final client = _clientWith(h.httpClient);
      final session = client.openSession(
          const OpenSessionOptions(autoApprove: true, stepUp: 'none'));
      expect(session.token.length, greaterThan(20));

      final env = transferEnvelope(groupAccount, 'GLwfvaHrB4uGRKZwfw2ztj.sp',
          BigInt.from(1000), BigInt.from(7),
          defaults:
              const EnvelopeDefaults(policyId: 'p', requestId: 'req-session'));
      final result = await client.sign(env,
          const MpcCallerAuth(dappOrigin: 'https://bank.example', role: 2));

      expect(result.account, groupAccount);
      final sent = h.calls[0].body['request'] as Map<String, dynamic>;
      final sentSession = sent['session'] as Map<String, dynamic>;
      expect(sentSession['session_token'], session.token);
      expect(sentSession['auto_approve'], true);
      expect(h.calls[0].headers['idempotency-key'], 'req-session');
      expect(h.calls[0].headers['authorization'], 'Bearer bank-token');
    });

    test('closeSession drops the token', () {
      final client = _clientWith(_signingHttp().httpClient);
      client.openSession();
      expect(client.session, isNotNull);
      client.closeSession();
      expect(client.session, isNull);
    });

    test('maps coordinator error responses to typed codes', () async {
      final mock = MockClient((req) async => http.Response(
            jsonEncode({
              'error': {'code': 'POLICY_DENIED', 'message': 'amount over cap'}
            }),
            403,
            headers: {'content-type': 'application/json'},
          ));
      final client = _clientWith(mock);
      final env = transferEnvelope(
          groupAccount, 'GLwfvaHrB4uGRKZwfw2ztj.sp', BigInt.one, BigInt.one,
          defaults: const EnvelopeDefaults(policyId: 'p'));
      expect(
          await _codeOf(client.sign(
              env, const MpcCallerAuth(dappOrigin: 'https://bank.example'))),
          'POLICY_DENIED');
    });

    test(
        '401 without a code is UNAUTHORIZED; network failure is UPSTREAM_UNAVAILABLE',
        () async {
      final unauth = MockClient((req) async => http.Response('{}', 401));
      final env = transferEnvelope(
          groupAccount, 'GLwfvaHrB4uGRKZwfw2ztj.sp', BigInt.one, BigInt.one,
          defaults: const EnvelopeDefaults(policyId: 'p'));
      expect(
          await _codeOf(_clientWith(unauth)
              .sign(env, const MpcCallerAuth(dappOrigin: 'x'))),
          'UNAUTHORIZED');

      final broken =
          MockClient((req) async => throw Exception('connection refused'));
      expect(
          await _codeOf(_clientWith(broken)
              .sign(env, const MpcCallerAuth(dappOrigin: 'x'))),
          'UPSTREAM_UNAVAILABLE');
    });

    test('rejects a signature for a different binding', () async {
      final h = _signingHttp({'tx_hash': '00' * 32});
      final client = _clientWith(h.httpClient);
      final env = transferEnvelope(
          groupAccount, 'GLwfvaHrB4uGRKZwfw2ztj.sp', BigInt.one, BigInt.one,
          defaults: const EnvelopeDefaults(policyId: 'p'));
      expect(
          await _codeOf(client.sign(env, const MpcCallerAuth(dappOrigin: 'x'))),
          'BINDING_MISMATCH');
    });

    test('rejects a malformed signature length', () async {
      final h = _signingHttp({'signature': base64.encode(Uint8List(32))});
      final client = _clientWith(h.httpClient);
      final env = transferEnvelope(
          groupAccount, 'GLwfvaHrB4uGRKZwfw2ztj.sp', BigInt.one, BigInt.one,
          defaults: const EnvelopeDefaults(policyId: 'p'));
      expect(
          await _codeOf(client.sign(env, const MpcCallerAuth(dappOrigin: 'x'))),
          'SIGNATURE_INVALID');
    });
  });

  group('mpc-backup: mnemonic seals the client share', () {
    const meta = ShareBackupMeta(
        account: groupAccount,
        groupPubkeyHex: groupPubkeyHex,
        policyId: 'group:42');
    final share = Uint8List(32)..fillRange(0, 32, 0x42);

    test('export → import round-trips', () async {
      final backup =
          await exportShareBackup(share, mnemonic, meta, createdAtMs: 123);
      expect(backup.account, groupAccount);
      final restored = await importShareBackup(backup, mnemonic);
      expect(restored, share);
      expect(await verifyShareBackup(backup, mnemonic), isTrue);
    });

    test('a different mnemonic cannot open the backup', () async {
      final backup = await exportShareBackup(share, mnemonic, meta);
      expect(await verifyShareBackup(backup, otherMnemonic), isFalse);
      expect(await _codeOf(importShareBackup(backup, otherMnemonic)),
          'UNAUTHORIZED');
    });

    test('the AAD binds the backup to its account (no transplant)', () async {
      final backup = await exportShareBackup(share, mnemonic, meta);
      final moved = backup.copyWith(account: 'GLwfvaHrB4uGRKZwfw2ztj.sp');
      expect(await _codeOf(importShareBackup(moved, mnemonic)), 'UNAUTHORIZED');
    });

    test('rotation re-seals under a new mnemonic without changing the share',
        () async {
      final before = await exportShareBackup(share, mnemonic, meta);
      final after = await rotateBackupMnemonic(before, mnemonic, otherMnemonic);
      expect(after.account, before.account);
      expect(after.groupPubkey, before.groupPubkey);
      expect(await verifyShareBackup(after, otherMnemonic), isTrue);
      expect(await verifyShareBackup(after, mnemonic), isFalse);
      expect(await importShareBackup(after, otherMnemonic), share);
    });

    test('a backup kit needs at least two independently salted copies',
        () async {
      expect(await _codeOf(createBackupSet(share, mnemonic, meta, copies: 1)),
          'INVALID_ENVELOPE');

      final kit = await createBackupSet(share, mnemonic, meta,
          copies: 2, createdAtMs: 99);
      expect(kit.backups.length, 2);
      expect(kit.backups[0].salt, isNot(kit.backups[1].salt));
      final ok = await verifyBackupSet(kit, mnemonic);
      expect(ok.ok, isTrue);
      expect(ok.valid, 2);
      expect(ok.total, 2);

      final tampered = kit.copyWith(backups: [
        kit.backups[0],
        kit.backups[1].copyWith(account: 'other.sp')
      ]);
      final bad = await verifyBackupSet(tampered, mnemonic);
      expect(bad.ok, isFalse);
      expect(bad.valid, 1);
      expect(bad.total, 2);

      final roundTrip = decodeBackupSet(encodeBackupSet(kit));
      expect(roundTrip.backups.length, 2);
      expect((await verifyBackupSet(roundTrip, mnemonic)).ok, isTrue);
    });
  });

  group('wallet-frost: MpcSigner', () {
    test('rejects an account that is not the group key address', () {
      final client = _clientWith(_signingHttp().httpClient);
      expect(
        () => createMpcSigner(MpcSignerConfig(
            account: 'GLwfvaHrB4uGRKZwfw2ztj.sp',
            groupPubkeyHex: groupPubkeyHex,
            policyId: 'p',
            client: client)),
        throwsA(
            isA<MpcError>().having((e) => e.code, 'code', 'BINDING_MISMATCH')),
      );
    });

    test('signTransaction returns a v2 SignedTx with the group pubkey',
        () async {
      final h = _signingHttp();
      final client = _clientWith(h.httpClient);
      final signer = createMpcSigner(MpcSignerConfig(
        account: groupAccount,
        groupPubkeyHex: groupPubkeyHex,
        policyId: 'p',
        client: client,
        chainId: BigInt.one,
        dappOrigin: 'https://bank.example',
      ));
      final tx = await signer.signTransaction(groupAccount,
          'GLwfvaHrB4uGRKZwfw2ztj.sp', BigInt.from(1000), BigInt.from(7));
      expect(tx.pubkey, groupPubkeyHex);
      expect(tx.sigVersion, 2);
      expect(tx.signature.length, 128);
      final sent = h.calls[0].body['request'] as Map<String, dynamic>;
      expect(sent['account'], groupAccount);
    });

    test('signContractCall signs the contract-call bytes', () async {
      final h = _signingHttp();
      final client = _clientWith(h.httpClient);
      final signer = createMpcSigner(MpcSignerConfig(
        account: groupAccount,
        groupPubkeyHex: groupPubkeyHex,
        policyId: 'p',
        client: client,
        now: () => 1700000000000,
      ));
      final call = await signer.signContractCall(
          'GLwfvaHrB4uGRKZwfw2ztj.sp', 'transfer', 'a=1', 7, BigInt.one);
      expect(call.callerPubkey, groupPubkeyHex);
      expect(call.callerNonce, 7);
      final sent = h.calls[0].body['request'] as Map<String, dynamic>;
      expect(sent['kind'], 'contract_call');
    });

    test('refuses to sign a transfer from a different address', () async {
      final client = _clientWith(_signingHttp().httpClient);
      final signer = createMpcSigner(MpcSignerConfig(
          account: groupAccount,
          groupPubkeyHex: groupPubkeyHex,
          policyId: 'p',
          client: client));
      expect(
          () => signer.signTransaction(
              'GLwfvaHrB4uGRKZwfw2ztj.sp', 'x.sp', BigInt.one, BigInt.one),
          throwsA(isA<MpcError>()
              .having((e) => e.code, 'code', 'BINDING_MISMATCH')));
    });

    test('fails closed without an audited device FROST backend', () async {
      final client = _clientWith(_signingHttp().httpClient);
      final signer = createMpcSigner(MpcSignerConfig(
          account: groupAccount,
          groupPubkeyHex: groupPubkeyHex,
          policyId: 'p',
          client: client));
      expect(
          () => signer.signRound1(Uint8List(32)),
          throwsA(isA<MpcError>()
              .having((e) => e.code, 'code', 'BACKEND_UNAVAILABLE')));
    });

    test('delegates round participation to a provided device backend',
        () async {
      final device = _TestDevice();
      final client = _clientWith(_signingHttp().httpClient);
      final signer = createMpcSigner(MpcSignerConfig(
          account: groupAccount,
          groupPubkeyHex: groupPubkeyHex,
          policyId: 'p',
          client: client,
          device: device));
      final sig = await signer.signMessage(Uint8List.fromList([1, 2, 3]));
      expect(sig.length, 64);
      expect(device.signed, isTrue);
    });
  });

  group('mpc-webauthn: sealed client share', () {
    const meta = ShareBackupMeta(
        account: groupAccount,
        groupPubkeyHex: groupPubkeyHex,
        policyId: 'group:42');

    test('feature detection does not throw outside a browser', () {
      expect(isWebAuthnAvailable(), isFalse);
    });

    test(
        'passcode wrap key seals and reopens the share, and the AAD is enforced',
        () async {
      final salt = mpcRandomBytes(16);
      final key = await derivePasscodeKey('password123', salt);
      final share = Uint8List(32)..fillRange(0, 32, 0x42);
      final sealed = await sealClientShare(
          share, key, meta, mpcRandomBytes(32), mpcRandomBytes(16));
      expect(await unwrapClientShare(sealed, key), share);

      final transplanted = SealedClientShare(
        blob: sealed.blob,
        account: 'GLwfvaHrB4uGRKZwfw2ztj.sp',
        groupPubkeyHex: sealed.groupPubkeyHex,
        policyId: sealed.policyId,
        prfSalt: sealed.prfSalt,
        credentialId: sealed.credentialId,
      );
      expect(
          await _codeOf(unwrapClientShare(transplanted, key)), 'UNAUTHORIZED');
    });

    test('sealed shares round-trip through JSON', () async {
      final salt = mpcRandomBytes(16);
      final key = await derivePasscodeKey('password123', salt);
      final share = Uint8List(32)..fillRange(0, 32, 0x42);
      final sealed = await sealClientShare(
          share, key, meta, mpcRandomBytes(32), mpcRandomBytes(16));
      final decoded = decodeSealedShare(encodeSealedShare(sealed));
      expect(decoded.account, sealed.account);
      expect(await unwrapClientShare(decoded, key), share);
    });
  });
}

class _TestDevice implements FrostDeviceBackend {
  bool signed = false;
  @override
  String get kind => 'test';
  @override
  Future<Uint8List> commit(String sessionId, Uint8List preimage) async =>
      Uint8List(32);
  @override
  Future<Uint8List> sign(String sessionId, Uint8List preimage,
          List<Uint8List> commitments) async =>
      Uint8List(64);
  @override
  Future<Uint8List> signMessage(Uint8List message) async {
    signed = true;
    return Uint8List(64);
  }
}

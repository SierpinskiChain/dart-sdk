import 'dart:convert';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:sierpinskichain_sdk/sierpinskichain_sdk.dart';
import 'package:test/test.dart';

const address = '2zDGnzwBeJdccJDQyRfPRZ.sp';
const member = '8B7AaEZ6Dv9gSjRzGdtgBCBbJ9j7CnnHH5XKcsf7B5gD.sp';

class _Captured {
  late String method;
  late Map<String, dynamic> params;
}

({AppStateClient client, _Captured cap}) _makeClient(Object result) {
  final cap = _Captured();
  final mock = MockClient((req) async {
    final m = jsonDecode(req.body) as Map<String, dynamic>;
    cap.method = m['method'] as String;
    cap.params =
        m['params'] is Map ? Map<String, dynamic>.from(m['params'] as Map) : {};
    return http.Response(
        jsonEncode({'jsonrpc': '2.0', 'result': result, 'id': m['id']}), 200);
  });
  final client = AppStateClient(
      const AppStateClientConfig(nodeUrl: 'http://localhost:40410'),
      sdk: SierpinskiClient(
          const SierpinskiClientConfig(nodeUrl: 'http://localhost:40410'),
          httpClient: mock));
  return (client: client, cap: cap);
}

Uint8List _filled(int n, int v) => Uint8List(n)..fillRange(0, n, v);

void main() {
  group('app grant envelopes', () {
    test('seal/open round-trips the key and its binding', () async {
      final kp = generateKemKeyPair(_filled(64, 11));
      final appKey = Uint8List.fromList(List.generate(appKeyLen, (i) => i));
      final env = await sealAppGrant(appKey, kp.publicKey,
          const AppGrantBinding(namespaceId: 4242, member: 7, keyVersion: 3));
      expect(env.length, grantEnvelopeLen);

      final opened = await openAppGrant(kp.secretKey, env);
      expect(toHex(opened.appKey), toHex(appKey));
      expect(opened.namespaceId, BigInt.from(4242));
      expect(opened.member, BigInt.from(7));
      expect(opened.keyVersion, 3);
    });

    test('the wrong member cannot open the envelope', () async {
      final kp = generateKemKeyPair(_filled(64, 12));
      final other = generateKemKeyPair(_filled(64, 13));
      final env = await sealAppGrant(_filled(appKeyLen, 1), kp.publicKey,
          const AppGrantBinding(namespaceId: 1, member: 2, keyVersion: 1));
      await expectLater(openAppGrant(other.secretKey, env), throwsA(anything));
    });

    test('commitment is 32 bytes and changes with the binding', () async {
      final kp = generateKemKeyPair(_filled(64, 14));
      final appKey = _filled(appKeyLen, 2);
      final a = await sealAppGrant(appKey, kp.publicKey,
          const AppGrantBinding(namespaceId: 1, member: 2, keyVersion: 1));
      final b = await sealAppGrant(appKey, kp.publicKey,
          const AppGrantBinding(namespaceId: 1, member: 2, keyVersion: 2));
      expect(appGrantCommitment(a).length, 32);
      expect(appGrantCommitmentHex(a).length, 64);
      expect(appGrantCommitmentHex(a), isNot(appGrantCommitmentHex(b)));
    });
  });

  group('AppStateClient', () {
    test('createSessionStatement matches the node preimage', () {
      expect(createSessionStatement(42, address, 1700000000000, 7),
          'spc-caller-session-v1|42|$address|1700000000000|7');
      expect(
          createSessionStatement(
              BigInt.from(42), address, BigInt.from(5), BigInt.from(6)),
          'spc-caller-session-v1|42|$address|5|6');
    });

    test('createApp sends appCreate and parses the namespace id', () async {
      final t = _makeClient({
        'status': 'ok',
        'namespace_id': 12345,
        'app_id': 'notes',
        'schema_version': 1,
        'height': 9,
      });
      final res = await t.client.createApp(appId: 'notes', address: address);
      expect(t.cap.method, 'appCreate');
      expect(t.cap.params['app_id'], 'notes');
      expect(res.namespaceId, BigInt.from(12345));
      expect(res.height, 9);
    });

    test('get decodes the hex value', () async {
      final t = _makeClient({
        'namespace_id': 1,
        'key': 'note',
        'value': '68656c6c6f',
        'encoding': 'hex',
      });
      final entry = await t.client
          .get(namespaceId: BigInt.from(1), key: 'note', address: address);
      expect(utf8.decode(entry.value), 'hello');
      expect(t.cap.method, 'appGet');
      expect(t.cap.params['namespace_id'], '1');
    });

    test('list passes the session and decodes each item', () async {
      final t = _makeClient({
        'namespace_id': 1,
        'total': 1,
        'items': [
          {'key': 'note:1', 'value': '6869', 'encoding': 'hex'}
        ],
      });
      final res = await t.client.list(
        namespaceId: BigInt.from(1),
        address: address,
        prefix: 'note:',
        session: AppSession(
          pubkeyHex: 'aa' * 32,
          signatureHex: 'bb' * 64,
          expiryMs: 1800000000000,
          nonce: 3,
        ),
      );
      expect(res.total, 1);
      expect(utf8.decode(res.items[0].value), 'hi');
      expect(t.cap.params['prefix'], 'note:');
      expect(t.cap.params['caller_session_nonce'], '3');
      expect(t.cap.params['caller_session_expiry'], '1800000000000');
    });

    test('list forwards include_reserved and decodes key_hex', () async {
      final t = _makeClient({
        'namespace_id': 1,
        'total': 2,
        'items': [
          {'key': 'note:1', 'value': '6869', 'encoding': 'hex'},
          {'key_hex': '006b76', 'value': '0001', 'encoding': 'hex'},
        ],
      });
      final res = await t.client.list(
          namespaceId: BigInt.from(1), address: address, includeReserved: true);
      expect(t.cap.params['include_reserved'], true);
      expect(res.items[0].keyEncoding, 'utf8');
      expect(toHex(res.items[0].keyBytes),
          toHex(Uint8List.fromList(utf8.encode('note:1'))));
      expect(res.items[1].keyEncoding, 'hex');
      expect(res.items[1].key, '006b76');
      expect(toHex(res.items[1].keyBytes), '006b76');
    });

    test('put sends utf8 values and reuses an op id', () async {
      final t = _makeClient({
        'status': 'ok',
        'namespace_id': 1,
        'key': 'k',
        'op_id': '00' * 16,
        'chunks': 1,
        'bytes': 2,
        'height': 4,
      });
      final opId = _filled(16, 0x5a);
      final res = await t.client.put(
          namespaceId: BigInt.from(1),
          key: 'k',
          address: address,
          value: 'hi',
          opId: opId);
      expect(t.cap.params['value'], 'hi');
      expect(t.cap.params['encoding'], 'utf8');
      expect(t.cap.params['op_id'], '5a' * 16);
      expect(res.chunks, 1);
    });

    test('grant forwards the sealed commitment and key version', () async {
      final t = _makeClient({
        'status': 'ok',
        'namespace_id': 1,
        'member': member,
        'role': 'writer',
        'key_version': 3,
        'height': 5,
      });
      await t.client.grant(
        namespaceId: BigInt.from(1),
        address: address,
        member: member,
        role: appRoleWriter,
        keyVersion: 3,
        commitment: 'cc' * 32,
      );
      expect(t.cap.params['role'], 'writer');
      expect(t.cap.params['key_version'], 3);
      expect(t.cap.params['commitment'], 'cc' * 32);
    });

    test('root parses the committed key version', () async {
      final t = _makeClient({
        'namespace_id': 1,
        'root': 'ab' * 32,
        'key_version': 4,
      });
      final res = await t.client.root(BigInt.from(1));
      expect(res.rootHex, 'ab' * 32);
      expect(res.keyVersion, 4);
    });

    test('prepare returns one preimage per emitted op', () async {
      final t = _makeClient({
        'op': 'appPut',
        'principal': '18010581237294075282',
        'count': 2,
        'ops': [
          {
            'index': 0,
            'op_type': 16,
            'op_hash': 'aa' * 32,
            'nonce': 7,
            'preimage':
                'spc-state-op-v1|0|16|${'aa' * 32}|18010581237294075282|7',
          },
          {
            'index': 1,
            'op_type': 16,
            'op_hash': 'bb' * 32,
            'nonce': 8,
            'preimage':
                'spc-state-op-v1|0|16|${'bb' * 32}|18010581237294075282|8',
          },
        ],
      });
      final prepared = await t.client.prepare(PrepareParams(
        op: 'appPut',
        namespaceId: BigInt.from(9),
        key: 'blob',
        address: address,
        value: _filled(300, 0x42),
        nonce: 7,
      ));
      expect(t.cap.method, 'appPrepare');
      expect(t.cap.params['op'], 'appPut');
      expect(t.cap.params['namespace_id'], '9');
      expect(t.cap.params['value'], '42' * 300);
      expect(t.cap.params['encoding'], 'hex');
      expect(t.cap.params['nonce'], '7');
      expect(prepared.count, 2);
      expect(prepared.principal, BigInt.parse('18010581237294075282'));
      expect(prepared.ops[1].index, 1);
      expect(prepared.ops[1].opType, 16);
      expect(prepared.ops[1].nonce, BigInt.from(8));
    });

    test('prepare for appCreate sends the app id the server hashes', () async {
      final t = _makeClient(
          {'op': 'appCreate', 'principal': 1, 'count': 1, 'ops': []});
      await t.client.prepare(PrepareParams(
          op: 'appCreate', appId: 'notes', address: address, nonce: 1));
      expect(t.cap.params['app_id'], 'notes');
      expect(t.cap.params['schema_version'], 1);
      expect(t.cap.params['nonce'], '1');
    });

    test('put forwards signed proofs with sig_version', () async {
      final t = _makeClient({
        'status': 'ok',
        'namespace_id': 1,
        'key': 'k',
        'op_id': '00' * 16,
        'chunks': 1,
        'bytes': 2,
        'height': 4,
      });
      await t.client.put(
        namespaceId: BigInt.from(1),
        key: 'k',
        address: address,
        value: 'hi',
        proofs: [
          StateOpProofInput(
              pubkey: 'aa' * 32,
              signature: 'bb' * 64,
              nonce: BigInt.from(7),
              sigVersion: 1)
        ],
      );
      final proofs = t.cap.params['proofs'] as List;
      expect(proofs.length, 1);
      expect(proofs[0]['pubkey'], 'aa' * 32);
      expect(proofs[0]['signature'], 'bb' * 64);
      expect(proofs[0]['nonce'], '7');
      expect(proofs[0]['sig_version'], 1);
    });

    test('freeze/unfreeze/retire send the flag ops', () async {
      final frozen = _makeClient(
          {'status': 'ok', 'namespace_id': 42, 'frozen': true, 'height': 10});
      final f = await frozen.client
          .freeze(namespaceId: BigInt.from(42), address: address);
      expect(frozen.cap.method, 'appFreeze');
      expect(frozen.cap.params['namespace_id'], '42');
      expect(f.frozen, true);
      expect(f.namespaceId, BigInt.from(42));

      final thawed = _makeClient(
          {'status': 'ok', 'namespace_id': 42, 'frozen': false, 'height': 11});
      final t = await thawed.client
          .unfreeze(namespaceId: BigInt.from(42), address: address);
      expect(thawed.cap.method, 'appUnfreeze');
      expect(t.frozen, false);

      final retired = _makeClient(
          {'status': 'ok', 'namespace_id': 42, 'retired': true, 'height': 12});
      final r = await retired.client
          .retire(namespaceId: BigInt.from(42), address: address);
      expect(retired.cap.method, 'appRetire');
      expect(r.retired, true);
    });

    test('prepare for appFreeze sends the flag params', () async {
      final t = _makeClient(
          {'op': 'appFreeze', 'principal': 1, 'count': 1, 'ops': []});
      await t.client.prepare(PrepareParams(
          op: 'appFreeze',
          namespaceId: BigInt.from(42),
          address: address,
          nonce: 9));
      expect(t.cap.params['op'], 'appFreeze');
      expect(t.cap.params['namespace_id'], '42');
      expect(t.cap.params['nonce'], '9');
    });
  });

  group('retrying an app op', () {
    test('newOpId is 16 bytes and submitWithRetry reuses closure', () async {
      final opId = newOpId();
      expect(opId.length, 16);

      var calls = 0;
      final seen = <String>[];
      final result = await submitWithRetry(() async {
        calls += 1;
        seen.add(toHex(opId));
        if (calls < 3) throw StateError('transient');
        return 'ok';
      }, attempts: 3, delay: Duration.zero);
      expect(result, 'ok');
      expect(calls, 3);
      expect(seen.toSet().length, 1);
      expect(toHex(fromHex(seen[0])), seen[0]);
    });
  });
}

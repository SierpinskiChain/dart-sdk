import 'dart:convert';

import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:sierpinskichain_sdk/sierpinskichain_sdk.dart';
import 'package:test/test.dart';

void main() {
  group('SierpinskiClient', () {
    test('getNodeInfo sends a JSON-RPC 2.0 envelope and parses the result',
        () async {
      late Map<String, dynamic> body;
      late http.Request captured;
      final mock = MockClient((req) async {
        captured = req;
        body = jsonDecode(req.body) as Map<String, dynamic>;
        return http.Response(
          jsonEncode({
            'jsonrpc': '2.0',
            'result': {
              'node_id': 'abc123',
              'version': '1.18.0',
              'height': 42,
              'peer_count': 3,
              'chain_id': 2
            },
            'id': body['id'],
          }),
          200,
        );
      });
      final client = SierpinskiClient(
        const SierpinskiClientConfig(nodeUrl: 'http://localhost:40410'),
        httpClient: mock,
      );

      final info = await client.getNodeInfo();
      expect(captured.url.toString(), 'http://localhost:40410/rpc');
      expect(body['method'], 'getNodeInfo');
      expect(body['jsonrpc'], '2.0');
      expect((body['params'] as Map)['caller_principal'], 0);
      expect(info.nodeId, 'abc123');
      expect(info.blockHeight, 42);
    });

    test('getBalance parses a bigint from the wire', () async {
      final mock = MockClient((req) async {
        final m = jsonDecode(req.body) as Map<String, dynamic>;
        expect(m['method'], 'getBalance');
        return http.Response(
          jsonEncode({
            'jsonrpc': '2.0',
            'result': {'address': 'abcdef12.sp', 'balance': 5000000},
            'id': m['id']
          }),
          200,
        );
      });
      final client = SierpinskiClient(
        const SierpinskiClientConfig(nodeUrl: 'http://localhost'),
        httpClient: mock,
      );
      expect(await client.getBalance('abcdef12.sp'), BigInt.from(5000000));
    });

    test('sendTransaction sends the signed fields', () async {
      late Map<String, dynamic> params;
      final mock = MockClient((req) async {
        final m = jsonDecode(req.body) as Map<String, dynamic>;
        params = m['params'] as Map<String, dynamic>;
        return http.Response(
          jsonEncode({
            'jsonrpc': '2.0',
            'result': {'txHash': 'newhash', 'status': 'accepted'},
            'id': m['id']
          }),
          200,
        );
      });
      final client = SierpinskiClient(
        const SierpinskiClientConfig(nodeUrl: 'http://localhost'),
        httpClient: mock,
      );
      final res = await client.sendTransaction(
        from: 'abcdef12.sp',
        to: '12345678.sp',
        amount: BigInt.from(500),
        nonce: BigInt.from(3),
        signature: 'sig',
        pubkey: 'pk',
      );
      expect(res.txHash, 'newhash');
      expect(res.status, 'accepted');
      expect(params['amount'], 500);
      expect(params['nonce'], 3);
    });

    test('RPC error maps to RpcResponseError', () async {
      final mock = MockClient((req) async {
        final m = jsonDecode(req.body) as Map<String, dynamic>;
        return http.Response(
          jsonEncode({
            'jsonrpc': '2.0',
            'error': {'code': -32601, 'message': 'Method not found'},
            'id': m['id']
          }),
          200,
        );
      });
      final client = SierpinskiClient(
        const SierpinskiClientConfig(nodeUrl: 'http://localhost'),
        httpClient: mock,
      );
      expect(
        () => client.rpc('nope'),
        throwsA(isA<RpcResponseError>().having((e) => e.code, 'code', -32601)),
      );
    });

    test('HTTP error maps to RpcHttpError', () async {
      final mock =
          MockClient((req) async => http.Response('unauthorized', 401));
      final client = SierpinskiClient(
        const SierpinskiClientConfig(nodeUrl: 'http://localhost'),
        httpClient: mock,
      );
      expect(() => client.getNodeInfo(), throwsA(isA<RpcHttpError>()));
    });

    test('bearer token is attached', () async {
      late http.Request captured;
      final mock = MockClient((req) async {
        captured = req;
        return http.Response(
            jsonEncode({'jsonrpc': '2.0', 'result': {}, 'id': 1}), 200);
      });
      final client = SierpinskiClient(
        const SierpinskiClientConfig(
            nodeUrl: 'http://localhost', authToken: 'secret-token'),
        httpClient: mock,
      );
      await client.getNodeInfo();
      expect(captured.headers['Authorization'], 'Bearer secret-token');
    });

    test('getSbts maps kyc_list rows', () async {
      final mock = MockClient((req) async {
        final m = jsonDecode(req.body) as Map<String, dynamic>;
        expect(m['method'], 'kyc_list');
        return http.Response(
          jsonEncode({
            'jsonrpc': '2.0',
            'result': [
              {
                'sbt_id': 11,
                'type': 'kyc',
                'issuer': 'x.sp',
                'level': 'kyc_level_1',
                'expires_at': 99
              }
            ],
            'id': m['id'],
          }),
          200,
        );
      });
      final client = SierpinskiClient(
        const SierpinskiClientConfig(nodeUrl: 'http://localhost'),
        httpClient: mock,
      );
      final sbts = await client.getSbts('alice.sp');
      expect(sbts.length, 1);
      expect(sbts.first.level, 'kyc_level_1');
    });
  });

  group('KYC helpers', () {
    test('normalizeKycLevel + meetsKyc', () {
      expect(normalizeKycLevel('standard'), KycLevel.standard);
      expect(normalizeKycLevel('weird'), KycLevel.none);
      expect(meetsKyc(KycLevel.standard, KycLevel.basic), isTrue);
      expect(meetsKyc(KycLevel.basic, KycLevel.standard), isFalse);
    });
  });
}

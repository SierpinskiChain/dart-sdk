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

    test('getPeers parses the live peer table and healthy/active flags',
        () async {
      late Map<String, dynamic> body;
      final mock = MockClient((req) async {
        body = jsonDecode(req.body) as Map<String, dynamic>;
        return http.Response(
          jsonEncode({
            'jsonrpc': '2.0',
            'result': [
              {
                'id': 1,
                'host': '134.209.97.229',
                'port': 40508,
                'status': 'connected',
                'connected': true,
                'healthy': true,
                'active': true,
                'tip': 10,
              },
              {
                'id': 5,
                'host': '139.59.122.4',
                'port': 40526,
                'status': 'connected',
                'connected': false,
                'healthy': true,
                'active': true,
                'tip': 10,
              },
              // An older node predating healthy/active: fall back to connected.
              {
                'id': 7,
                'host': '157.245.59.178',
                'port': 40534,
                'status': 'disconnected',
                'connected': false,
                'tip': 0,
              },
            ],
            'id': body['id'],
          }),
          200,
        );
      });
      final client = SierpinskiClient(
        const SierpinskiClientConfig(nodeUrl: 'http://localhost:40410'),
        httpClient: mock,
      );

      final peers = await client.getPeers();
      expect(body['method'], 'getPeers');
      expect(peers, hasLength(3));
      expect(peers[0].id, 1);
      expect(peers[0].host, '134.209.97.229');
      expect(peers[0].connected, isTrue);
      expect(peers[0].healthy, isTrue);
      expect(peers[0].active, isTrue);
      // A healthy leaf node with no socket to this root node.
      expect(peers[1].connected, isFalse);
      expect(peers[1].healthy, isTrue);
      // No healthy field -> falls back to connected.
      expect(peers[2].healthy, isFalse);
      expect(peers[2].active, isFalse);
    });

    test('a trailing /rpc in nodeUrl does not double to /rpc/rpc', () async {
      late Uri captured;
      final mock = MockClient((req) async {
        captured = req.url;
        final m = jsonDecode(req.body) as Map<String, dynamic>;
        return http.Response(
          jsonEncode({
            'jsonrpc': '2.0',
            'result': {
              'node_id': 'abc123',
              'version': '1.22.0',
              'height': 42,
              'peer_count': 3,
              'chain_id': 2
            },
            'id': m['id'],
          }),
          200,
        );
      });
      final client = SierpinskiClient(
        const SierpinskiClientConfig(
            nodeUrl: 'https://rpc.testnet.sierpinskichain.com/rpc'),
        httpClient: mock,
      );
      await client.getNodeInfo();
      expect(
          captured.toString(), 'https://rpc.testnet.sierpinskichain.com/rpc');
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

  group('rpcBatch', () {
    test('sends one rpcBatch POST and unwraps per-item results/errors',
        () async {
      final posts = <Map<String, dynamic>>[];
      final mock = MockClient((req) async {
        final m = jsonDecode(req.body) as Map<String, dynamic>;
        posts.add(m);
        return http.Response(
          jsonEncode({
            'jsonrpc': '2.0',
            'id': m['id'],
            'result': {
              'results': [
                {
                  'jsonrpc': '2.0',
                  'id': 1,
                  'result': {'height': 42}
                },
                {
                  'jsonrpc': '2.0',
                  'id': 2,
                  'error': {'code': -32601, 'message': 'Method not found'}
                },
              ],
            },
          }),
          200,
        );
      });
      final client = SierpinskiClient(
        const SierpinskiClientConfig(nodeUrl: 'http://localhost'),
        httpClient: mock,
      );
      final out = await client.rpcBatch([
        {'method': 'getNodeInfo', 'params': <String, dynamic>{}},
        {'method': 'noSuch', 'params': <String, dynamic>{}},
      ]);
      expect(posts.length, 1);
      expect(posts.first['method'], 'rpcBatch');
      final reqs = (posts.first['params'] as Map)['requests'] as List;
      expect(reqs.map((r) => r['method']).toList(), ['getNodeInfo', 'noSuch']);
      expect((reqs[0]['params'] as Map)['caller_principal'], 0);
      expect(out[0]['result'], {'height': 42});
      expect((out[1]['error'] as Map)['code'], -32601);
    });

    test('splits requests past the per-call cap and aligns by id', () async {
      var posts = 0;
      final mock = MockClient((req) async {
        posts += 1;
        final m = jsonDecode(req.body) as Map<String, dynamic>;
        final reqs = (m['params'] as Map)['requests'] as List;
        return http.Response(
          jsonEncode({
            'jsonrpc': '2.0',
            'id': m['id'],
            'result': {
              'results': [
                for (final r in reqs)
                  {
                    'jsonrpc': '2.0',
                    'id': r['id'],
                    'result': {'height': r['params']['height']},
                  },
              ],
            },
          }),
          200,
        );
      });
      final client = SierpinskiClient(
        const SierpinskiClientConfig(nodeUrl: 'http://localhost'),
        httpClient: mock,
      );
      final out = await client.rpcBatch([
        for (var i = 1; i <= 150; i++)
          {
            'method': 'getBlock',
            'params': {'height': i},
          },
      ]);
      expect(posts, 2);
      expect(out.length, 150);
      expect((out.first['result'] as Map)['height'], 1);
      expect((out.last['result'] as Map)['height'], 150);
    });

    test('turns a batch-level error into per-item errors', () async {
      final mock = MockClient((req) async {
        final m = jsonDecode(req.body) as Map<String, dynamic>;
        return http.Response(
          jsonEncode({
            'jsonrpc': '2.0',
            'id': m['id'],
            'result': {
              'accepted': false,
              'error': 'batch too large (max 1000)',
            },
          }),
          200,
        );
      });
      final client = SierpinskiClient(
        const SierpinskiClientConfig(nodeUrl: 'http://localhost'),
        httpClient: mock,
      );
      final out = await client.rpcBatch([
        {
          'method': 'getBlock',
          'params': {'height': 1}
        },
        {
          'method': 'getBlock',
          'params': {'height': 2}
        },
      ]);
      expect(out.length, 2);
      expect((out[0]['error'] as Map)['message'], 'batch too large (max 1000)');
    });
  });
}

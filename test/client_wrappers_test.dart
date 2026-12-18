import 'dart:convert';

import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:sierpinskichain_sdk/sierpinskichain_sdk.dart';
import 'package:test/test.dart';

SierpinskiClient _clientWith(
    Future<Object?> Function(String method, Object? params) onRpc) {
  final mock = MockClient((req) async {
    final m = jsonDecode(req.body) as Map<String, dynamic>;
    final result = await onRpc(m['method'] as String, m['params']);
    return http.Response(
        jsonEncode({'jsonrpc': '2.0', 'result': result, 'id': m['id']}), 200);
  });
  return SierpinskiClient(
      const SierpinskiClientConfig(nodeUrl: 'http://localhost'),
      httpClient: mock);
}

void main() {
  group('escrow wrappers', () {
    test('createEscrow sends wire params and maps the result', () async {
      late Map<String, dynamic> sent;
      final client = _clientWith((method, params) async {
        expect(method, 'createEscrow');
        sent = Map<String, dynamic>.from(params as Map);
        return {
          'accepted': true,
          'escrow_id': 7,
          'status': 'created',
        };
      });
      final res = await client.createEscrow(CreateEscrowParams(
        mode: '2of2',
        buyer: 'alice.sp',
        seller: BigInt.from(12345),
        amount: BigInt.from(1000),
      ));
      expect(sent['mode'], '2of2');
      expect(sent['buyer'], 'alice.sp');
      expect(sent['seller'], '12345');
      expect(sent['amount'], 1000);
      expect(sent['caller_principal'], 0);
      expect(sent.containsKey('escrow_id'), isFalse);
      expect(res.accepted, isTrue);
      expect(res.escrowId, BigInt.from(7));
    });

    test('getEscrow maps a full record', () async {
      final client = _clientWith((method, params) async {
        expect(method, 'getEscrow');
        return {
          'accepted': true,
          'escrow_id': 9,
          'mode': '2of3',
          'status': 'funded',
          'buyer': 1,
          'seller': 2,
          'arbiter': 3,
          'amount': '500',
          'created_at': 10,
          'auto_refund_at': 20,
          'funded_at': 11,
          'closed_at': 0,
          'settlement': 'none',
        };
      });
      final rec =
          await client.getEscrow(GetEscrowParams(escrowId: BigInt.from(9)));
      expect(rec.mode, '2of3');
      expect(rec.status, 'funded');
      expect(rec.arbiter, BigInt.from(3));
      expect(rec.autoRefundAt, BigInt.from(20));
    });

    test('resolveDispute sends outcome and maps settlement', () async {
      late Map<String, dynamic> sent;
      final client = _clientWith((method, params) async {
        sent = Map<String, dynamic>.from(params as Map);
        return {
          'accepted': true,
          'escrow_id': 9,
          'status': 'resolved',
          'settled': true,
          'outcome': 'release',
        };
      });
      final res = await client.resolveDispute(ResolveDisputeParams(
          escrowId: BigInt.from(9), actor: 'arb.sp', outcome: 'release'));
      expect(sent['outcome'], 'release');
      expect(sent['actor'], 'arb.sp');
      expect(res.settled, isTrue);
      expect(res.outcome, 'release');
    });
  });

  group('multisig wrappers', () {
    test('createMultisig and getMultisigPendingTxs', () async {
      final client = _clientWith((method, params) async {
        if (method == 'createMultisig') {
          return {'accepted': true, 'account_id': 3};
        }
        if (method == 'getMultisigPendingTxs') {
          return [
            {
              'id': 1,
              'account_id': 3,
              'approvals': [0]
            }
          ];
        }
        return {};
      });
      await client.createMultisig(
          CreateMultisigParams(signers: ['a.sp', 'b.sp'], threshold: 2));
      final pending = await client
          .getMultisigPendingTxs(GetMultisigPendingTxsParams(accountId: 3));
      expect(pending.length, 1);
    });
  });

  group('confidential wrappers', () {
    test('shield stringifies amounts and parses op result', () async {
      late Map<String, dynamic> sent;
      final client = _clientWith((method, params) async {
        expect(method, 'shield');
        sent = Map<String, dynamic>.from(params as Map);
        return {'status': 'queued', 'proof_digest': 'abc'};
      });
      final res = await client.shield(ShieldParams(
        token: 'SPC',
        from: 'alice.sp',
        amount: BigInt.from(42),
        commitment: 'c1',
        dummyCommitment: 'c0',
        proof: 'p',
      ));
      expect(sent['amount'], '42');
      expect(sent['dummy_commitment'], 'c0');
      expect(sent['caller_principal'], 0);
      expect(res.status, 'queued');
      expect(res.proofDigest, 'abc');
    });

    test('unshield sends exit_amount and to', () async {
      late Map<String, dynamic> sent;
      final client = _clientWith((method, params) async {
        sent = Map<String, dynamic>.from(params as Map);
        return {'status': 'queued'};
      });
      await client.unshield(UnshieldParams(
        token: 'SPC',
        from: 'alice.sp',
        fee: 0,
        anchor: 'a',
        nullifiers: const ['n1', 'n2'],
        commitments: const ['c1', 'c2'],
        proof: 'p',
        exitAmount: 99,
        to: 'bob.sp',
      ));
      expect(sent['exit_amount'], '99');
      expect(sent['to'], 'bob.sp');
    });

    test('getPoolInfo parses fields', () async {
      final client = _clientWith((method, params) async => {
            'enabled': true,
            'root': '00ff',
            'escrow': 10,
            'fees': 1,
            'notes': 4,
            'anchors': 3,
          });
      final info = await client.getPoolInfo('SPC');
      expect(info.enabled, isTrue);
      expect(info.root, '00ff');
      expect(info.notes, 4);
      expect(info.anchors, 3);
    });
  });

  test('getBalanceFull echoes address', () async {
    final client = _clientWith((method, params) async => {
          'address': 'abcdef12.sp',
          'balance': '1234',
        });
    final b = await client.getBalanceFull('abcdef12.sp');
    expect(b.address, 'abcdef12.sp');
    expect(b.balance, BigInt.from(1234));
  });
}

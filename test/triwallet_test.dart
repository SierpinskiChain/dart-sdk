import 'dart:convert';

import 'package:sierpinskichain_sdk/sierpinskichain_sdk.dart';
import 'package:test/test.dart';

void main() {
  group('parseSignResult', () {
    test('parses a JSON-string sign result', () {
      final out = parseSignResult(
          jsonEncode({'signature': '0xabc', 'pubkey': '0xdef'}));
      expect(out.signature, '0xabc');
      expect(out.pubkey, '0xdef');
    });

    test('falls back to the raw string as signature when not JSON', () {
      final out = parseSignResult('plain-signature');
      expect(out.signature, 'plain-signature');
      expect(out.pubkey, '');
    });

    test('reads an object sign result', () {
      final out = parseSignResult({'signature': '0xabc', 'pubkey': '0xdef'});
      expect(out.signature, '0xabc');
      expect(out.pubkey, '0xdef');
    });

    test('keeps the v3 PQ binding from an object result', () {
      final pq = {
        'address': '11111111111111111111111111111111111111111111.sp',
        'alg': 4,
        'pqPubkey': '0x${'33' * 1952}',
        'pqSignature': '0x${'44' * 3309}',
      };
      final out =
          parseSignResult({'signature': '0xabc', 'pubkey': '0xdef', 'pq': pq});
      expect(out.pq?.alg, 4);
      expect(out.pq?.address, pq['address']);
      expect(out.pq?.pqPubkey, pq['pqPubkey']);
      expect(out.pq?.pqSignature, pq['pqSignature']);
    });

    test('keeps the v3 PQ binding from a JSON-string result', () {
      final out = parseSignResult(jsonEncode({
        'signature': '0xabc',
        'pubkey': '0xdef',
        'pq': {'alg': 4, 'pqPubkey': '0x33', 'pqSignature': '0x44'},
      }));
      expect(
          out.pq,
          const TriWalletPqBinding(
              alg: 4, pqPubkey: '0x33', pqSignature: '0x44'));
    });

    test('drops unknown PQ fields and ignores a non-object pq', () {
      final out = parseSignResult({
        'signature': 's',
        'pubkey': 'p',
        'pq': {'alg': 4, 'junk': 'x'},
      });
      expect(out.pq, const TriWalletPqBinding(alg: 4));

      final none =
          parseSignResult({'signature': 's', 'pubkey': 'p', 'pq': 'nope'});
      expect(none.pq, isNull);
    });
  });

  group('TriWallet v1→v2 migration compatibility', () {
    const v1 = '57UwQ6QfKqgK.sp';
    const v2 = '6twJ7NGdpFm73sgy4jbmtp.sp';

    test('normalizes a legacy bare string-array response', () {
      final r = normalizeConnectResult([v1]);
      expect(r.accounts, [v1]);
    });

    test('normalizes the legacy { accounts } object', () {
      final r = normalizeConnectResult({
        'accounts': [v1]
      });
      expect(r.accounts, [v1]);
    });

    test('keeps aliases from an upgraded wallet', () {
      final r = normalizeConnectResult({
        'accounts': [v2],
        'legacyAccounts': [v1],
        'migratedFrom': {v1: v2},
        'accountsDetailed': [
          {
            'address': v2,
            'legacyAddress': v1,
            'pubkey': '0xabc',
            'spName': 'alice.sp'
          }
        ],
        'pubkey': '0xabc',
        'signature': '0xsig',
      });
      expect(r.accounts, [v2]);
      expect(r.legacyAccounts, [v1]);
      expect(r.accountsDetailed?.first.address, v2);
      expect(r.accountsDetailed?.first.legacyAddress, v1);
      expect(r.accountsDetailed?.first.pubkey, '0xabc');
      expect(r.accountsDetailed?.first.spName, 'alice.sp');
      expect(addressAliasMap(r), {v1: v2});
    });

    test('preserves the v3 PQ binding from a connect result', () {
      final r = normalizeConnectResult({
        'accounts': [v2],
        'signature': '0xsig',
        'pubkey': '0xabc',
        'pq': {
          'address': v2,
          'alg': 4,
          'pqPubkey': '0xpqpk',
          'pqSignature': '0xpqsig',
          'ignored': 'drop me',
        },
      });
      expect(
        r.pq,
        const TriWalletPqBinding(
          address: v2,
          alg: 4,
          pqPubkey: '0xpqpk',
          pqSignature: '0xpqsig',
        ),
      );
    });

    test('derives the alias map from per-account detail when no map is sent',
        () {
      final r = normalizeConnectResult({
        'accounts': [v2],
        'accountsDetailed': [
          {'address': v2, 'legacyAddress': v1}
        ],
      });
      expect(addressAliasMap(r), {v1: v2});
    });

    test('resolves a stored v1 session to the current v2 address', () {
      final r = normalizeConnectResult({
        'accounts': [v2],
        'migratedFrom': {v1: v2},
      });
      expect(resolveConnectedAddress(r, v1), v2);
      expect(resolveConnectedAddress(r, v2), v2);
      expect(resolveConnectedAddress(r, 'unrelated0001.sp'), isNull);
    });

    test('parses send results from both shapes', () {
      expect(parseSendResult('0xhash').hash, '0xhash');
      final r = parseSendResult({'hash': '0xhash', 'from': v2});
      expect(r.hash, '0xhash');
      expect(r.from, v2);
      expect(parseSendResult(null).hash, '');
    });

    test('malformed payloads never throw', () {
      expect(normalizeConnectResult('not-json').accounts, isEmpty);
      expect(
        normalizeConnectResult({
          'accounts': [1, null, v2]
        }).accounts,
        [v2],
      );
    });
  });

  group('URL building', () {
    test('buildConnectUrl encodes spc_request and redirect_uri', () {
      final req = DappRequest(
        id: 'spc_1_abc',
        method: DappMethod.signMessage,
        params: ['nonce-1'],
        origin: 'https://vimo.test',
      );
      final url = buildConnectUrl(walletUrl: triWalletUrl, request: req);
      expect(url, startsWith('https://triwallet.org/dapp/connect?'));
      expect(url, contains('spc_request='));
      // Decode the query value back to the original JSON.
      final q = Uri.parse(url).queryParameters['spc_request']!;
      final decoded =
          jsonDecode(Uri.decodeComponent(q)) as Map<String, dynamic>;
      expect(decoded['method'], 'spc_signMessage');
      expect((decoded['params'] as List).first, 'nonce-1');
      expect(decoded['id'], 'spc_1_abc');

      final withRedirect = buildRedirectUrl(
        walletUrl: triWalletUrl,
        request: req,
        redirectUri: 'https://vimo.test/login',
      );
      expect(Uri.parse(withRedirect).queryParameters['redirect_uri'],
          'https://vimo.test/login');

      // Matches the TS SDK encoding: double-encoded spc_request (URLSearchParams
      // over encodeURIComponent(JSON)), single-encoded redirect_uri.
      final rawQuery = Uri.parse(withRedirect).query;
      expect(rawQuery, contains('spc_request=%257B%2522id%2522'));
      expect(
          rawQuery, contains('redirect_uri=https%3A%2F%2Fvimo.test%2Flogin'));
    });
  });

  group('parseRedirectResponse', () {
    String enc(Object v) => Uri.encodeComponent(jsonEncode(v));

    test('returns raw sign result + message', () {
      final out = parseRedirectResponse(
        spcResponse: enc({
          'result': jsonEncode({'signature': '0xabc', 'pubkey': '0xdef'})
        }),
        method: DappMethod.signMessage,
        message: 'nonce-1',
      );
      expect(out?.method, 'spc_signMessage');
      expect(out?.message, 'nonce-1');
      expect(
          out?.result, jsonEncode({'signature': '0xabc', 'pubkey': '0xdef'}));
      expect(out?.error, isNull);
    });

    test('surfaces a wallet error', () {
      final out = parseRedirectResponse(
        spcResponse: enc({
          'error': {'message': 'User rejected'}
        }),
        method: DappMethod.signMessage,
      );
      expect(out?.error, 'User rejected');
    });

    test('returns null when there is no spc_response', () {
      expect(
          parseRedirectResponse(spcResponse: null, method: 'spc_signMessage'),
          isNull);
      expect(parseRedirectResponse(spcResponse: '', method: 'spc_signMessage'),
          isNull);
    });

    test('invalid payload returns an error, not a throw', () {
      final out =
          parseRedirectResponse(spcResponse: '%/', method: 'spc_signMessage');
      expect(out?.error, isNotNull);
    });
  });

  group('TriWalletConnector', () {
    test('connect caches accounts and signs with a fake transport', () async {
      const v2 = '6twJ7NGdpFm73sgy4jbmtp.sp';
      final seen = <DappRequest>[];
      Future<Object?> fake(DappRequest r) async {
        seen.add(r);
        switch (r.method) {
          case DappMethod.requestAccounts:
            return {
              'accounts': [v2]
            };
          case DappMethod.signMessage:
            return jsonEncode({'signature': '0xsig', 'pubkey': '0xpk'});
          case DappMethod.hasSbt:
            return true;
          case DappMethod.sendTransaction:
            return {'hash': '0xhash', 'from': v2};
          default:
            return null;
        }
      }

      final c =
          TriWalletConnector(transport: fake, origin: 'https://vimo.test');
      final conn = await c.connect(challenge: 'challenge-1');
      expect(conn.accounts, [v2]);
      expect(c.accounts, [v2]);
      // The challenge is sent as params ["", challenge].
      expect(seen.first.method, 'spc_requestAccounts');
      expect((seen.first.params[1]), 'challenge-1');

      final sig = await c.signMessage('hello');
      expect(sig.signature, '0xsig');
      expect(sig.pubkey, '0xpk');

      expect(await c.hasSbt(v2, 'kyc_level_1'), isTrue);
      final send = await c.sendTransaction(
        TxParams(from: v2, to: 'ALfbrwqT2HAn.sp', amount: '1000'),
      );
      expect(send.hash, '0xhash');
    });
  });

  group('native dApp requests (TriWallet P31)', () {
    const state = 'a1b2c3d4e5f60718293a4b5c6d7e8f90';

    test('origin and scheme helpers', () {
      expect(isNativeOrigin('native:bisco'), isTrue);
      expect(isNativeOrigin('https://bisco.cc'), isFalse);
      expect(schemeOf('bisco://wallet-return'), 'bisco');
      expect(isCustomSchemeUri('bisco://wallet-return'), isTrue);
      expect(isCustomSchemeUri('https://bisco.cc/cb'), isFalse);
      expect(isCustomSchemeUri('javascript:alert(1)'), isFalse);
    });

    test('buildNativeRequestUrl carries the native marker', () {
      final url = buildNativeRequestUrl(
        walletUrl: triWalletUrl,
        method: DappMethod.signMessage,
        params: ['hello'],
        redirectUri: 'bisco://wallet-return',
        scheme: 'bisco',
        name: 'BISCO',
        rendezvous: 'https://bisco.cc/api/state',
        spcState: state,
      );
      expect(url, startsWith('https://triwallet.org/dapp/connect?'));
      final q = Uri.parse(url).queryParameters;
      expect(q['redirect_uri'], 'bisco://wallet-return');
      final req = jsonDecode(Uri.decodeComponent(q['spc_request']!))
          as Map<String, dynamic>;
      expect(req['origin'], 'native:bisco');
      expect((req['native_app'] as Map)['scheme'], 'bisco');
      expect((req['native_app'] as Map)['rendezvous'],
          'https://bisco.cc/api/state');
      expect(req['spc_state'], state);
      expect(req['method'], 'spc_signMessage');
    });

    test('buildNativeRequestUrl refuses a bad or mismatched redirect_uri', () {
      expect(
        () => buildNativeRequestUrl(
          walletUrl: triWalletUrl,
          method: DappMethod.signMessage,
          params: const [],
          redirectUri: 'https://bisco.cc/cb',
          scheme: 'bisco',
        ),
        throwsArgumentError,
      );
      expect(
        () => buildNativeRequestUrl(
          walletUrl: triWalletUrl,
          method: DappMethod.signMessage,
          params: const [],
          redirectUri: 'evil://cb',
          scheme: 'bisco',
        ),
        throwsArgumentError,
      );
      expect(
        () => buildNativeRequestUrl(
          walletUrl: triWalletUrl,
          method: DappMethod.signMessage,
          params: const [],
          redirectUri: 'bisco://wallet-return',
          scheme: 'a b',
        ),
        throwsArgumentError,
      );
    });

    test('parseNativeResponse reads the encoded payload', () {
      String enc(Object v) => Uri.encodeComponent(jsonEncode(v));
      final out = parseNativeResponse(enc({
        'type': 'SPC_RESPONSE',
        'id': 'spc_1',
        'result': {'signature': 's'},
      }));
      expect(out?.id, 'spc_1');
      expect(out?.result, {'signature': 's'});
      expect(out?.hasError, isFalse);

      final err = parseNativeResponse(enc({
        'id': 'spc_1',
        'error': {'message': 'nope'},
      }));
      expect(err?.errorMessage, 'nope');
      expect(err?.hasError, isTrue);

      expect(parseNativeResponse(null), isNull);
      expect(parseNativeResponse(''), isNull);
      expect(parseNativeResponse('not json'), isNull);
      expect(parseNativeResponse(enc({'result': 1})), isNull);
    });

    test('parseNativeCallbackUrl reads a full deep link', () {
      final link = 'bisco://wallet-return?spc_response=${Uri.encodeComponent(
        jsonEncode({
          'id': 'spc_1',
          'result': {'ok': true}
        }),
      )}';
      final out = parseNativeCallbackUrl(link);
      expect(out?.id, 'spc_1');
      expect(out?.result, {'ok': true});
      expect(parseNativeCallbackUrl('bisco://wallet-return'), isNull);
    });

    test('createGrantState POSTs the rendezvous and validates the id',
        () async {
      final seen = <String>[];
      final id = await createGrantState(
        'https://bisco.cc/api/state/',
        http: (url, {method, body}) async {
          seen.add('${method ?? 'GET'} $url');
          return {'state': state};
        },
      );
      expect(id, state);
      expect(seen.single, 'POST https://bisco.cc/api/state');
    });

    test('createGrantState rejects a malformed state id', () async {
      await expectLater(
        createGrantState(
          'https://bisco.cc/api/state',
          http: (url, {method, body}) async => {'state': '0123456789abcdef'},
        ),
        throwsStateError,
      );
    });
  });
}

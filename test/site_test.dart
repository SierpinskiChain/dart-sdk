import 'dart:convert';

import 'package:sierpinskichain_sdk/sierpinskichain_sdk.dart';
import 'package:test/test.dart';

const _katAddress = '8H3uhhVFTgqe3Bkzhk3ivYhCY7PL6eBgUXuZz4cdbh6e.sp';

class _FakeClient extends SierpinskiClient {
  final List<Map<String, Object?>> calls = [];

  _FakeClient()
      : super(const SierpinskiClientConfig(nodeUrl: 'http://localhost'));

  @override
  Future<T> rpc<T>(String method, [Object? params]) async {
    final p =
        params is Map ? Map<String, dynamic>.from(params) : <String, dynamic>{};
    calls.add({'method': method, 'params': p});
    switch (method) {
      case 'sitePublish':
      case 'siteRenew':
      case 'siteDomainAdd':
      case 'siteDomainDel':
      case 'siteRetire':
        return <String, dynamic>{'status': 'ok', 'pending': true} as T;
      case 'siteGet':
        return <String, dynamic>{
          'site_id': '42',
          'address': _katAddress,
          'owner': '7',
          'name': 'myapp',
          'manifest_hash': 'ab' * 32,
          'entry': '/index.html',
          'created_at': '1',
          'updated_at': '2',
          'expires_at': '3',
          'status': 0,
        } as T;
      case 'siteDomainVerify':
        return <String, dynamic>{'status': 'ok', 'pending': true} as T;
      case 'dnsResolve':
        return <String, dynamic>{
          'name': '_fractal.app.example.com',
          'txt': ['fractal-verify=5a5a'],
        } as T;
      case 'sitePrepare':
        return <String, dynamic>{
          'op': 'sitePublish',
          'principal': '7',
          'op_type': 78,
          'op_hash': 'ab' * 32,
          'nonce': 9,
          'now': 1700000000,
          'preimage': 'spc-state-op-v1|1|78|ab|7|9',
        } as T;
      case 'resolveSite':
        return <String, dynamic>{
          'found': true,
          'site_id': 9,
          'address': _katAddress,
          'status': 0,
        } as T;
      default:
        return <String, dynamic>{} as T;
    }
  }
}

void main() {
  group('site address derivation (v3)', () {
    test('matches the node TS SDK KAT for owner 7 / myapp', () {
      final addr = siteAddressFromPrincipal(BigInt.from(7), 'myapp');
      expect(addr, _katAddress);
      expect(addr.length, 47);
      expect(addr.endsWith('.sp'), isTrue);
      expect(isV3SpAddress(addr), isTrue);
      expect(isV3SpAddress('not-an-address'), isFalse);
    });

    test('is scoped by both owner and name', () {
      final a = siteAddressFromPrincipal(BigInt.from(7), 'myapp');
      expect(siteAddressFromPrincipal(BigInt.from(7), 'other'), isNot(a));
      expect(siteAddressFromPrincipal(BigInt.from(8), 'myapp'), isNot(a));
    });

    test('addressToPrincipal is the v3 address→u64 mapping', () {
      final p = addressToPrincipal(_katAddress);
      expect(p >= BigInt.zero && p < (BigInt.one << 64), isTrue);
      expect(addressToPrincipal(_katAddress), p);
      expect(() => addressToPrincipal('nope'), throwsFormatException);
      expect(siteAddress(_katAddress, 'myapp'),
          siteAddressFromPrincipal(p, 'myapp'));
    });
  });

  group('manifest', () {
    test('buildManifest hashes, dedupes and sets the SPA fallback', () {
      final site = buildManifest({
        'index.html': utf8.encode('<html>'),
        'assets/app.js': utf8.encode('js'),
        'assets/copy.js': utf8.encode('js'),
      });
      expect(site.manifest.v, 1);
      expect(site.manifest.entry, '/index.html');
      expect(site.manifest.fallback, '/index.html');
      expect(
          site.manifest.files['/index.html']!.ct, 'text/html; charset=utf-8');
      expect(site.manifest.files['/assets/app.js']!.len, 2);
      expect(site.blobs.length, 2);
      expect(site.manifestHash, hashBytes(site.manifestBytes));
    });

    test('manifest is deterministic regardless of insertion order', () {
      final a = buildManifest({
        'b.txt': utf8.encode('b'),
        'a.txt': utf8.encode('a'),
      });
      final b = buildManifest({
        'a.txt': utf8.encode('a'),
        'b.txt': utf8.encode('b'),
      });
      expect(a.manifestHash, b.manifestHash);
    });

    test('contentTypeFor and sitePathFor helpers', () {
      expect(contentTypeFor('/index.html'), 'text/html; charset=utf-8');
      expect(contentTypeFor('/x.wasm'), 'application/wasm');
      expect(contentTypeFor('/noext'), 'application/octet-stream');
      expect(sitePathFor(r'assets\app.js'), '/assets/app.js');
      expect(isValidSiteName('my-app-2'), isTrue);
      expect(isValidSiteName('-bad'), isFalse);
      expect(siteHost('myapp'), 'https://myapp.spcapp.net');
      // host suffix follows the chain: testnet (2) spcapp.dev, else spcapp.net
      expect(siteHostSuffixForChain(2), 'spcapp.dev');
      expect(siteHostSuffixForChain(BigInt.from(2)), 'spcapp.dev');
      expect(siteHostSuffixForChain(1), 'spcapp.net');
      expect(siteHostSuffixForChain(3), 'spcapp.net');
      expect(siteHost('myapp', suffix: siteHostSuffixForChain(2)),
          'https://myapp.spcapp.dev');
    });
  });

  group('SiteClient wire shapes', () {
    test('publish sends address + caller_principal and clamps periods',
        () async {
      final c = _FakeClient();
      final sites = SiteClient(c, address: 'owner.sp');
      final res = await sites.publish(
          name: 'myapp', manifestHash: 'ab' * 32, periods: 99);
      expect(res.status, 'ok');
      expect(res.pending, isTrue);
      final call = c.calls.single;
      expect(call['method'], 'sitePublish');
      final params = call['params'] as Map<String, dynamic>;
      expect(params['address'], 'owner.sp');
      expect(params['caller_principal'], 'owner.sp');
      expect(params['periods'], 12);
      expect(params['entry'], '/index.html');
    });

    test('get can look up by derived address', () async {
      final c = _FakeClient();
      final rec = await SiteClient(c).get(address: _katAddress);
      expect((c.calls.single['params'] as Map)['address'], _katAddress);
      expect(rec.address, _katAddress);
      expect(rec.siteId, '42');
    });

    test('resolveHost returns the address when found', () async {
      final c = _FakeClient();
      final r = await SiteClient(c).resolveHost('myapp.spcapp.net');
      expect(r.found, isTrue);
      expect(r.siteId, '9');
      expect(r.address, _katAddress);
      expect(r.status, 0);
    });
  });

  group('domain verification + prepare', () {
    test('verifyDomain sends siteDomainVerify', () async {
      final c = _FakeClient();
      final r = await SiteClient(c, address: 'owner.sp')
          .verifyDomain(domain: 'app.example.com');
      expect(r.status, 'ok');
      final call = c.calls.single;
      expect(call['method'], 'siteDomainVerify');
      expect((call['params'] as Map)['domain'], 'app.example.com');
    });

    test('dnsResolve returns the txt view', () async {
      final c = _FakeClient();
      final r = await SiteClient(c).dnsResolve('_fractal.app.example.com');
      expect(r.txt, ['fractal-verify=5a5a']);
      expect(r.name, '_fractal.app.example.com');
    });

    test('prepare returns the op hash/preimage', () async {
      final c = _FakeClient();
      final r = await SiteClient(c).prepare(
          op: 'sitePublish', address: 'owner.sp', nonce: 9, now: 1700000000);
      expect(r['op_hash'], 'ab' * 32);
      expect(r['now'], 1700000000);
      final call = c.calls.single;
      expect(call['method'], 'sitePrepare');
    });

    test('domainTxtRecord builds the TXT name/value', () {
      final t = domainTxtRecord('app.example.com', '5A5A');
      expect(t.name, '_fractal.app.example.com');
      expect(t.type, 'TXT');
      expect(t.value, 'fractal-verify=5a5a');
    });
  });

  group('SiteRecord', () {
    test('parses the derived address', () {
      final rec = SiteRecord.fromJson({
        'site_id': '42',
        'address': _katAddress,
        'owner': '7',
        'name': 'myapp',
        'manifest_hash': 'ab' * 32,
        'entry': '/index.html',
        'created_at': '1',
        'updated_at': '2',
        'expires_at': '3',
        'status': 0,
      });
      expect(rec.siteId, '42');
      expect(rec.address, _katAddress);
      expect(rec.name, 'myapp');
      expect(rec.status, 0);
    });
  });
}

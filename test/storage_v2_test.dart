import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:sierpinskichain_sdk/sierpinskichain_sdk.dart';
import 'package:test/test.dart';

// ── Shared test vectors (single source of truth) ─────────────────────────────

// The vectors live in the monorepo at `zig/src/core/storage_v2_vectors.json`
// and are bundled with the SDK as `test/storage_v2_vectors.json` (the
// standalone dart-sdk mirror has no `zig/`). Prefer the bundled copy; when the
// monorepo file is present, assert the two are identical so the bundled copy
// cannot drift from the node's single source of truth.
Map<String, dynamic> _loadVectors() {
  final bundled = File('test/storage_v2_vectors.json');
  final monorepo = File('../../zig/src/core/storage_v2_vectors.json');
  String? bundledText =
      bundled.existsSync() ? bundled.readAsStringSync() : null;
  String? monoText = monorepo.existsSync() ? monorepo.readAsStringSync() : null;
  if (bundledText != null && monoText != null && bundledText != monoText) {
    throw StateError(
        'storage-v2 vectors drift: sdk/dart/test/storage_v2_vectors.json != zig/src/core/storage_v2_vectors.json');
  }
  final text = bundledText ?? monoText;
  if (text == null) {
    throw StateError('storage-v2 vectors not found (bundled or monorepo)');
  }
  return jsonDecode(text) as Map<String, dynamic>;
}

final Map<String, dynamic> _vectors = _loadVectors();

List<PlacementNode> _nodes(List<dynamic> raw) =>
    [for (final n in raw) PlacementNode.fromJson(Map<String, dynamic>.from(n))];

List<int> _ints(List<dynamic> raw) => [for (final v in raw) v as int];

Uint8List _bytes(List<int> list) => Uint8List.fromList(list);

void main() {
  // ── Placement ────────────────────────────────────────────────────────────

  group('placementFor (shared vectors)', () {
    final placement = _vectors['placement'] as Map<String, dynamic>;

    for (final group in [
      'uniform4',
      'weighted',
      'k1',
      'setSpread',
      'singleSetFallback'
    ]) {
      test('$group vectors match', () {
        final list = (placement[group] as List).cast<Map<String, dynamic>>();
        for (final v in list) {
          final got = placementFor(
            v['key'] as String,
            _nodes(v['nodes'] as List),
            v['k'] as int,
          );
          expect(got, _ints(v['expect'] as List), reason: 'key ${v['key']}');
        }
      });
    }

    test('membershipChange sample before/after match', () {
      final mc = placement['membershipChange'] as Map<String, dynamic>;
      final before = _nodes(mc['before'] as List);
      final after = _nodes(mc['after'] as List);
      final k = mc['k'] as int;
      for (final s in (mc['sample'] as List).cast<Map<String, dynamic>>()) {
        final key = s['key'] as String;
        expect(placementFor(key, before, k), _ints(s['before'] as List),
            reason: 'before $key');
        expect(placementFor(key, after, k), _ints(s['after'] as List),
            reason: 'after $key');
      }
    });

    test('defaultK is 3', () => expect(defaultK, 3));

    test('empty provider set and k=0 yield no holders', () {
      expect(placementFor('a' * 64, const [], 3), isEmpty);
      expect(
          placementFor('a' * 64, [const PlacementNode(id: 1, capacity: 10)], 0),
          isEmpty);
    });

    test('score ordering follows the shared-vector formula', () {
      // score = round(w / -ln(u) * 1e9) with w = capacity/total (weighted
      // rendezvous): a heavier provider wins the top slot proportionally.
      final nodes = [
        const PlacementNode(id: 1, capacity: 100),
        const PlacementNode(id: 2, capacity: 400),
      ];
      var heavy = 0;
      const samples = 500;
      for (var i = 0; i < samples; i++) {
        final key = objectId(utf8.encode('wtest-$i'));
        if (placementFor(key, nodes, 1).first == 2) heavy++;
      }
      expect(heavy, greaterThan(samples ~/ 2));
    });
  });

  // ── Content addressing ───────────────────────────────────────────────────

  group('shardId / objectId (shared vectors)', () {
    final erasure = _vectors['erasure'] as Map<String, dynamic>;

    test('shardId matches every vector', () {
      final shardIdVec = erasure['shardId'] as Map<String, dynamic>;
      final oid = shardIdVec['objectId'] as String;
      for (final entry
          in (shardIdVec['ids'] as List).cast<Map<String, dynamic>>()) {
        expect(shardId(oid, entry['index'] as int), entry['id']);
      }
    });

    test('objectId is lowercase hex blake3 of the bytes', () {
      final hex = objectId(utf8.encode('sierpinski'));
      expect(hex, matches(RegExp(r'^[0-9a-f]{64}$')));
      expect(objectId(utf8.encode('sierpinski')), hex);
      expect(objectId(utf8.encode('sierpinski!')), isNot(hex));
    });
  });

  // ── GF(256) + Reed–Solomon ───────────────────────────────────────────────

  group('GF(256) arithmetic', () {
    test('gfMul identity/commutativity', () {
      for (var a = 0; a < 256; a++) {
        expect(gfMul(a, 1), a);
        expect(gfMul(a, 0), 0);
        for (var b = 0; b < 256; b += 37) {
          expect(gfMul(a, b), gfMul(b, a));
        }
      }
    });

    test('gfInv(a) * a == 1 for a != 0', () {
      for (var a = 1; a < 256; a++) {
        expect(gfMul(a, gfInv(a)), 1);
      }
    });

    test('xpow matches repeated multiplication', () {
      for (var x = 1; x < 20; x++) {
        var acc = 1;
        for (var e = 0; e < 8; e++) {
          expect(xpow(x, e), acc);
          acc = gfMul(acc, x);
        }
      }
    });
  });

  group('erasure codec (shared vectors)', () {
    final erasure = _vectors['erasure'] as Map<String, dynamic>;
    final vector = erasure['vector'] as Map<String, dynamic>;
    final k = vector['k'] as int;
    final p = vector['p'] as int;

    List<Uint8List> dataShards() => [
          for (final row in vector['data'] as List) _bytes(_ints(row as List)),
        ];
    List<Uint8List> allShards() => [
          for (final row in vector['data'] as List) _bytes(_ints(row as List)),
          for (final row in vector['parity'] as List)
            _bytes(_ints(row as List)),
        ];

    test('encodeShards reproduces the parity vector', () {
      final parity = encodeShards(dataShards(), k, p).sublist(k);
      expect([for (final s in parity) s.toList()], vector['parity']);
    });

    for (final name in ['reconstructA', 'reconstructB']) {
      test('decodeShards reconstructs from $name subset', () {
        final tc = erasure[name] as Map<String, dynamic>;
        final shards = [
          for (var i = 0; i < allShards().length; i++)
            IndexedShard(i, allShards()[i])
        ];
        final picked = [for (final i in _ints(tc['with'] as List)) shards[i]];
        final out = decodeShards(picked, k);
        expect([for (final s in out) s.toList()], tc['expect']);
      });
    }

    test('decodeShards throws on fewer than k shards', () {
      final shards = [
        for (var i = 0; i < allShards().length; i++)
          IndexedShard(i, allShards()[i])
      ];
      expect(() => decodeShards(shards.take(2).toList(), k), throwsRangeError);
    });

    test('decodeShards ignores duplicate indices', () {
      final shards = [
        for (var i = 0; i < allShards().length; i++)
          IndexedShard(i, allShards()[i])
      ];
      final tc = erasure['reconstructA'] as Map<String, dynamic>;
      final picked = [for (final i in _ints(tc['with'] as List)) shards[i]];
      picked.add(picked.first);
      final out = decodeShards(picked, k);
      expect([for (final s in out) s.toList()], tc['expect']);
    });
  });

  // ── Object encode/decode round-trips ─────────────────────────────────────

  group('encodeObject / decodeObject', () {
    final cases = <({String name, int size, int k, int p})>[
      (name: '1 byte', size: 1, k: 4, p: 2),
      (name: '500 bytes', size: 500, k: 4, p: 2),
      (name: '8192 bytes', size: 8192, k: 4, p: 2),
      (name: '8192 bytes k=8 p=3', size: 8192, k: 8, p: 3),
      (name: '1 MiB+1 k=8 p=3', size: 1024 * 1024 + 1, k: 8, p: 3),
      (name: 'empty object', size: 0, k: 1, p: 2),
    ];

    for (final c in cases) {
      test('round-trips ${c.name}', () {
        final bytes = Uint8List(c.size);
        for (var i = 0; i < bytes.length; i++) {
          bytes[i] = (i * 31 + 7) & 0xff;
        }
        final encoded = encodeObject(bytes, c.k, c.p);
        expect(encoded.shards.length, c.k + c.p);
        final indexed = [
          for (var i = 0; i < encoded.shards.length; i++)
            IndexedShard(i, encoded.shards[i])
        ];
        expect(decodeObject(indexed, c.k), bytes);
      });
    }

    test('any k of n shards reconstruct the object', () {
      final bytes = Uint8List(1000);
      for (var i = 0; i < bytes.length; i++) {
        bytes[i] = (i * 13) & 0xff;
      }
      const k = 4, p = 2;
      final encoded = encodeObject(bytes, k, p);
      final indexed = [
        for (var i = 0; i < encoded.shards.length; i++)
          IndexedShard(i, encoded.shards[i])
      ];
      final subsets = [
        [0, 1, 2, 3],
        [0, 1, 2, 4],
        [0, 3, 4, 5],
        [2, 3, 4, 5],
        [1, 2, 4, 5],
      ];
      for (final subset in subsets) {
        expect(decodeObject([for (final i in subset) indexed[i]], k), bytes);
      }
    });

    test('a corrupted shard is detected (implausible length prefix)', () {
      final bytes = Uint8List(512)..fillRange(0, 512, 0x42);
      const k = 4;
      final encoded = encodeObject(bytes, k, 2);
      final indexed = [
        for (var i = 0; i < encoded.shards.length; i++)
          IndexedShard(i, Uint8List.fromList(encoded.shards[i]))
      ];
      for (var i = 0; i < indexed[0].data.length; i++) {
        indexed[0].data[i] = 0xff;
      }
      expect(() => decodeObject(indexed.take(k).toList(), k), throwsRangeError);
    });

    test('shard length is max(4, ceil((len+4)/k))', () {
      final bytes = Uint8List(100);
      final encoded = encodeObject(bytes, 4, 2);
      final expected = ((100 + 4) + 4 - 1) ~/ 4;
      for (final s in encoded.shards) {
        expect(s.length, expected);
      }
    });

    test('encodeObject rejects non-positive k', () {
      expect(() => encodeObject(Uint8List(4), 0, 1), throwsRangeError);
    });
  });

  // ── Client-key encryption ────────────────────────────────────────────────

  group('deriveObjectKey / encryptObject / decryptObject', () {
    final key = _bytes([for (var i = 1; i <= 32; i++) i]);
    final salt = Uint8List(16)..fillRange(0, 16, 9);

    test('deriveObjectKey is 32 bytes and deterministic for a salt', () async {
      final a = await deriveObjectKey(key, salt);
      final b = await deriveObjectKey(key, salt);
      expect(a.length, 32);
      expect(a, b);
      final otherSalt = Uint8List(16)..fillRange(0, 16, 10);
      expect(await deriveObjectKey(key, otherSalt), isNot(a));
    });

    test('encryptObject / decryptObject round-trip', () async {
      final plaintext =
          Uint8List.fromList(utf8.encode('hello sierpinski storage v2'));
      final encrypted = await encryptObject(plaintext, key);
      expect(encrypted.salt.length, 16);
      expect(encrypted.ciphertext[0], 1);
      expect(encrypted.ciphertext.sublist(1, 17), encrypted.salt);
      expect(encrypted.ciphertext.length, 1 + 16 + 12 + plaintext.length + 16);
      expect(await decryptObject(encrypted.ciphertext, key), plaintext);
    });

    test('decryptObject handles empty plaintext', () async {
      final encrypted = await encryptObject(Uint8List(0), key);
      expect(await decryptObject(encrypted.ciphertext, key), isEmpty);
    });

    test('wrong key rejects', () async {
      final encrypted = await encryptObject(utf8.encode('secret'), key);
      final wrong = Uint8List(32)..fillRange(0, 32, 0xff);
      await expectLater(
          decryptObject(encrypted.ciphertext, wrong), throwsA(anything));
    });

    test('tampered tag rejects', () async {
      final encrypted = await encryptObject(utf8.encode('secret'), key);
      final tampered = Uint8List.fromList(encrypted.ciphertext);
      tampered[tampered.length - 1] ^= 0x01;
      await expectLater(decryptObject(tampered, key), throwsA(anything));
    });

    test('malformed header rejects', () async {
      await expectLater(decryptObject(Uint8List(3), key), throwsArgumentError);
      await expectLater(decryptObject(Uint8List(64)..fillRange(0, 64, 2), key),
          throwsArgumentError);
    });

    test('two encrypts of the same plaintext produce different ciphertexts',
        () async {
      final plaintext = utf8.encode('same bytes');
      final first = await encryptObject(plaintext, key);
      final second = await encryptObject(plaintext, key);
      expect(first.salt, isNot(second.salt));
      expect(first.ciphertext, isNot(second.ciphertext));
      expect(objectId(first.ciphertext), isNot(objectId(second.ciphertext)));
    });
  });

  // ── Helpers ──────────────────────────────────────────────────────────────

  group('parseHolders / mapStorageError', () {
    test('parses all holder shapes', () {
      expect(
          parseHolders({
            '0': [1, 2, 3],
            '1': [4]
          }),
          {
            0: [1, 2, 3],
            1: [4]
          });
      expect(
          parseHolders([
            [1, 2, 3],
            [4]
          ]),
          {
            0: [1, 2, 3],
            1: [4]
          });
      expect(
          parseHolders([
            {
              'node_ids': [1, 2]
            }
          ]),
          {
            0: [1, 2]
          });
      expect(parseHolders(null), isEmpty);
    });

    test('maps heuristically', () {
      StorageV2ErrorCode code(Object e) => mapStorageError(e).code;
      expect(code(const RpcResponseError(1, 'object not found')),
          StorageV2ErrorCode.notFound);
      expect(code(const RpcResponseError(1, 'quota exceeded')),
          StorageV2ErrorCode.quotaExceeded);
      expect(code(const RpcResponseError(1, 'payload too large')),
          StorageV2ErrorCode.quotaExceeded);
      expect(code(const RpcResponseError(1, 'auth required for caller')),
          StorageV2ErrorCode.authRequired);
      expect(code(const RpcResponseError(1, 'hash mismatch')),
          StorageV2ErrorCode.integrityFailed);
      expect(code(const RpcResponseError(1, 'invalid id')),
          StorageV2ErrorCode.badRequest);
      expect(code(const RpcResponseError(-32601, 'method missing')),
          StorageV2ErrorCode.rpcError);
    });
  });

  // ── StorageV2Client (mocked HTTP) ────────────────────────────────────────

  group('StorageV2Client', () {
    late List<Map<String, dynamic>> calls;
    late Map<String, dynamic> Function(Map<String, dynamic> body) handler;

    StorageV2Client makeClient() {
      final mock = MockClient((req) async {
        final body = jsonDecode(req.body) as Map<String, dynamic>;
        final method = body['method'] as String;
        final params =
            Map<String, dynamic>.from((body['params'] as Map?) ?? {});
        calls.add({'method': method, ...params});
        final out = handler(body);
        return http.Response(jsonEncode(out), 200);
      });
      return StorageV2Client(
        const SierpinskiClientConfig(nodeUrl: 'http://localhost:40410'),
        client: SierpinskiClient(
          const SierpinskiClientConfig(nodeUrl: 'http://localhost:40410'),
          httpClient: mock,
        ),
      );
    }

    Map<String, dynamic> ok(Object? result) =>
        {'jsonrpc': '2.0', 'result': result, 'id': 1};
    Map<String, dynamic> err(int code, String message) => {
          'jsonrpc': '2.0',
          'error': {'code': code, 'message': message},
          'id': 1,
        };

    Map<String, dynamic> defaultResponse(Map<String, dynamic> body) {
      final method = body['method'] as String;
      final params = Map<String, dynamic>.from((body['params'] as Map?) ?? {});
      switch (method) {
        case 'storagePut':
          final shards =
              (params['shards'] as List).cast<Map<String, dynamic>>();
          final k = params['k'] as int;
          final p = params['p'] as int;
          final holders = <String, List<int>>{};
          var bytes = 0;
          for (final s in shards) {
            holders['${s['index']}'] = [0];
            bytes += base64Decode(s['data_b64'] as String).length;
          }
          return ok({
            'accepted': true,
            'id': params['id'],
            'bytes': bytes,
            'holders': holders,
            'k': k,
            'p': p,
            'n': k + p,
            'pinned': params['pin'] == true,
          });
        case 'storageGet':
          return ok({
            'accepted': true,
            'id': params['id'],
            'payload_base64': base64Encode(utf8.encode('stored')),
          });
        case 'storageStat':
          return ok({
            'id': params['id'],
            'size': 1234,
            'k': 3,
            'p': 2,
            'n': 5,
            'holders': {
              '0': [0, 1, 2],
              '1': [3, 4]
            },
            'pinned': true,
            'status': 'active',
            'created_epoch': 7,
          });
        case 'storageDelete':
          return ok({'accepted': true, 'id': params['id'], 'deleted': true});
        case 'storageQuota':
          return ok({
            'used_bytes': 100,
            'limit_bytes': 1000,
            'objects': 2,
            'limit_objects': 10
          });
        case 'storageProviders':
          return ok({
            'providers': [
              {
                'node_id': 0,
                'capacity_bytes': 1000,
                'used_bytes': 100,
                'weight': 0.25,
                'status': 'active'
              },
              {
                'node_id': 1,
                'capacity_bytes': '3000',
                'used_bytes': 0,
                'weight': 0.75,
                'status': 'active'
              },
            ]
          });
        default:
          return err(-32601, 'unknown method $method');
      }
    }

    setUp(() {
      calls = [];
      handler = defaultResponse;
    });

    test('put public small object sends one storagePut with a single shard',
        () async {
      final store = makeClient();
      final bytes = Uint8List.fromList(utf8.encode('hello world'));
      final ref = await store.put(bytes);

      expect(calls.length, 1);
      final call = calls.single;
      expect(call['method'], 'storagePut');
      expect(call['id'], objectId(bytes));
      expect(call['k'], 1);
      expect(call['p'], 0);
      final shards = (call['shards'] as List).cast<Map<String, dynamic>>();
      expect(shards.length, 1);
      expect(shards[0]['index'], 0);
      expect(base64Decode(shards[0]['data_b64'] as String), bytes);

      expect(ref.id, objectId(bytes));
      expect(ref.k, 1);
      expect(ref.p, 0);
      expect(ref.n, 1);
      expect(ref.mode, 'public');
      expect(ref.holders, {
        0: [0]
      });
      expect(ref.originalSize, bytes.length);
    });

    test('put client-key seals before upload: id differs from plaintext id',
        () async {
      final store = makeClient();
      final bytes = Uint8List.fromList(utf8.encode('private photo bytes'));
      final key = Uint8List(32)..fillRange(0, 32, 5);
      final ref = await store.put(
          bytes, StorageV2PutOptions(mode: 'client-key', key: key));

      expect(ref.mode, 'client-key');
      expect(ref.id, isNot(objectId(bytes)));
      expect(ref.originalSize, bytes.length);
      final shards =
          (calls.single['shards'] as List).cast<Map<String, dynamic>>();
      final uploaded = base64Decode(shards.single['data_b64'] as String);
      expect(uploaded[0], 1);
      expect(uploaded.length, 1 + 16 + 12 + bytes.length + 16);
      expect(objectId(uploaded), ref.id);
      expect(await decryptObject(uploaded, key), bytes);
    });

    test('put client-key without key throws badRequest', () async {
      final store = makeClient();
      await expectLater(
        store.put(
            utf8.encode('x'), const StorageV2PutOptions(mode: 'client-key')),
        throwsA(isA<StorageV2Error>()
            .having((e) => e.code, 'code', StorageV2ErrorCode.badRequest)),
      );
    });

    test('put erasure-codes > 1 MiB and degrades k/p to provider count',
        () async {
      final store = makeClient();
      final big = Uint8List(1024 * 1024 + 1)
        ..fillRange(0, 1024 * 1024 + 1, 0x61);
      final ref = await store.put(big);
      expect(calls.map((c) => c['method']), contains('storageProviders'));
      final put = calls.firstWhere((c) => c['method'] == 'storagePut');
      expect(put['k'], 1);
      expect(put['p'], 1);
      final shards = (put['shards'] as List).cast<Map<String, dynamic>>();
      expect(shards.length, 2);
      expect(ref.k, 1);
      expect(ref.p, 1);
      final indexed = [
        for (final s in shards)
          IndexedShard(s['index'] as int,
              Uint8List.fromList(base64Decode(s['data_b64'] as String))),
      ];
      expect(decodeObject(indexed, 1), big);
    });

    test('put erasure-codes large objects with k=8 p=3 when enough providers',
        () async {
      handler = (body) {
        if (body['method'] == 'storageProviders') {
          return ok({
            'providers': [
              for (var i = 0; i < 11; i++)
                {
                  'node_id': i,
                  'capacity_bytes': 1000,
                  'used_bytes': 0,
                  'weight': 0.1,
                  'status': 'active'
                }
            ]
          });
        }
        return defaultResponse(body);
      };
      final store = makeClient();
      final big = Uint8List(1024 * 1024 + 1)..fillRange(0, 1024 * 1024 + 1, 7);
      final ref = await store.put(big);
      expect(ref.k, 8);
      expect(ref.p, 3);
      expect(ref.n, 11);
      final put = calls.firstWhere((c) => c['method'] == 'storagePut');
      expect((put['shards'] as List).length, 11);
    });

    test('get verifies integrity and returns bytes', () async {
      final store = makeClient();
      final id = objectId(utf8.encode('stored'));
      expect(await store.get(id), utf8.encode('stored'));
    });

    test('get throws integrityFailed on id mismatch', () async {
      final store = makeClient();
      await expectLater(
        store.get('0' * 64),
        throwsA(isA<StorageV2Error>()
            .having((e) => e.code, 'code', StorageV2ErrorCode.integrityFailed)),
      );
    });

    test('get decrypts a client-key object when key is provided', () async {
      final key = Uint8List(32)..fillRange(0, 32, 11);
      final plaintext = Uint8List.fromList(utf8.encode('decrypted payload'));
      final sealed = (await encryptObject(plaintext, key)).ciphertext;
      final id = objectId(sealed);
      handler = (body) {
        if (body['method'] == 'storageGet') {
          return ok({
            'accepted': true,
            'id': id,
            'payload_base64': base64Encode(sealed),
          });
        }
        return defaultResponse(body);
      };
      final store = makeClient();
      expect(await store.get(id, key: key), plaintext);
    });

    test('get with a wrong key throws integrityFailed', () async {
      final key = Uint8List(32)..fillRange(0, 32, 11);
      final sealed =
          (await encryptObject(utf8.encode('secret'), key)).ciphertext;
      final id = objectId(sealed);
      handler = (body) => ok({
            'accepted': true,
            'id': id,
            'payload_base64': base64Encode(sealed),
          });
      final store = makeClient();
      await expectLater(
        store.get(id, key: Uint8List(32)..fillRange(0, 32, 12)),
        throwsA(isA<StorageV2Error>()
            .having((e) => e.code, 'code', StorageV2ErrorCode.integrityFailed)),
      );
    });

    test('head returns typed metadata', () async {
      final store = makeClient();
      final head = await store.head('abc');
      expect(head.id, 'abc');
      expect(head.size, 1234);
      expect(head.k, 3);
      expect(head.p, 2);
      expect(head.n, 5);
      expect(head.holders, {
        0: [0, 1, 2],
        1: [3, 4]
      });
      expect(head.pinned, isTrue);
      expect(head.status, 'active');
      expect(head.createdEpoch, 7);
    });

    test('delete returns deleted=true', () async {
      final store = makeClient();
      final out = await store.delete('abc');
      expect(out.id, 'abc');
      expect(out.deleted, isTrue);
    });

    test('quota returns typed fields', () async {
      final store = makeClient();
      final quota = await store.quota();
      expect(quota.usedBytes, 100);
      expect(quota.limitBytes, 1000);
      expect(quota.objects, 2);
      expect(quota.limitObjects, 10);
    });

    test('providers returns typed list (numeric capacity from string)',
        () async {
      final store = makeClient();
      final providers = await store.providers();
      expect(providers.length, 2);
      expect(providers[0].nodeId, 0);
      expect(providers[0].capacityBytes, 1000);
      expect(providers[0].usedBytes, 100);
      expect(providers[0].weight, 0.25);
      expect(providers[0].status, 'active');
      expect(providers[1].nodeId, 1);
      expect(providers[1].capacityBytes, 3000);
    });

    test('wire errors map to typed StorageV2Error', () async {
      handler = (_) => err(1, 'object not found');
      final store = makeClient();
      await expectLater(
        store.head('missing'),
        throwsA(isA<StorageV2Error>()
            .having((e) => e.code, 'code', StorageV2ErrorCode.notFound)),
      );
    });

    test('placementFor on the client matches the shared vectors', () async {
      final store = makeClient();
      final placement = _vectors['placement'] as Map<String, dynamic>;
      final v = (placement['uniform4'] as List).first as Map<String, dynamic>;
      final providers = [
        for (final n in (v['nodes'] as List).cast<Map<String, dynamic>>())
          StorageV2Provider(
            nodeId: n['id'] as int,
            capacityBytes: n['capacity'] as num,
            usedBytes: 0,
            weight: 0,
            status: 'active',
          ),
      ];
      expect(store.placementFor(v['key'] as String, providers, v['k'] as int),
          _ints(v['expect'] as List));
    });
  });
}

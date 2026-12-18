import 'dart:convert';
import 'dart:typed_data';

import 'package:sierpinskichain_sdk/sierpinskichain_sdk.dart';
import 'package:test/test.dart';

const fixture = {
  'owner': '0bfd32fae238d62d0f5ec8cb38057ed54336e01b824d15995e7746e345c824ac',
  'cm0': '722445da3a7065a442868c1da12508ab23b53a0d777d9db672fa09e8702787b2',
  'cm1': '880e4272674f7a0a3db419994164985fdd369825e2c78ca72255bb587245d675',
  'nf0': '103bd68dde34f3cab3d3fa0cea5c8b910ef92350e762e6a2e6f6e4f018230745',
  'root': 'cee13b6c75a45a3d4fd0470b2f1fc457f0a019b6102fb47d14fdb96162e5e8e6',
};

Uint8List _fill(int n, int v) => Uint8List(n)..fillRange(0, n, v);

final Uint8List rcmB = _fill(32, 0x11);
final Uint8List ownerB = _fill(32, 0x22);
final Uint8List memoHashB = _fill(32, 0x33);
final Uint8List memoB = Uint8List.fromList(utf8.encode('invoice-42'));

OutputNote _output() => OutputNote(
      value: BigInt.from(250),
      rcm: rcmB,
      owner: ownerB,
      memoHash: memoHashB,
      memo: memoB,
    );

final Uint8List commitment =
    hashNote(BigInt.one, BigInt.from(250), rcmB, ownerB, memoHashB);

void main() {
  group('confidential hashing (Rust parity)', () {
    test('address, commitments, nullifier and tree root match the guest', () {
      final nk = _fill(32, 0x99);
      expect(toHex(shieldedAddress(nk)), fixture['owner']);
      expect(toHex(nullifierPublicKey(nk)).length, 64);

      final ownerF = fromHex(fixture['owner']!);
      final cm0 = hashNote(BigInt.one, BigInt.from(100), _fill(32, 0x11),
          ownerF, _fill(32, 0x31));
      final cm1 = hashNote(BigInt.one, BigInt.from(50), _fill(32, 0x12), ownerF,
          _fill(32, 0x32));
      expect(toHex(cm0), fixture['cm0']);
      expect(toHex(cm1), fixture['cm1']);
      expect(toHex(hashNullifier(nk, cm0)), fixture['nf0']);

      final tree = buildTree([cm0, cm1]);
      expect(toHex(tree.root), fixture['root']);
    });

    test('paths reproduce the root', () {
      final cm0 = fromHex(fixture['cm0']!);
      final cm1 = fromHex(fixture['cm1']!);
      final tree = buildTree([cm0, cm1]);
      for (var index = 0; index < 2; index++) {
        final leaf = index == 0 ? cm0 : cm1;
        final p = tree.path(index);
        var cur = leaf;
        for (var l = 0; l < p.sibling.length; l++) {
          cur = p.bit[l] == 0
              ? hashNode(cur, p.sibling[l])
              : hashNode(p.sibling[l], cur);
        }
        expect(toHex(cur), fixture['root']);
      }
    });

    test('a product leg binds the product id and switches mode', () {
      final nk = _fill(32, 0x99);
      final ownerF = fromHex(fixture['owner']!);
      final note0 = PlainNote(
          index: 0,
          value: BigInt.from(100),
          rcm: _fill(32, 0x11),
          owner: ownerF,
          memoHash: _fill(32, 0x31));
      final note1 = PlainNote(
          index: 1,
          value: BigInt.from(50),
          rcm: _fill(32, 0x12),
          owner: ownerF,
          memoHash: _fill(32, 0x32));
      final out0 = OutputNote(
          value: BigInt.from(120),
          rcm: _fill(32, 0x41),
          owner: ownerF,
          memoHash: _fill(32, 0x51));
      final out1 = OutputNote(
          value: BigInt.from(30),
          rcm: _fill(32, 0x42),
          owner: ownerF,
          memoHash: _fill(32, 0x52));
      final leaves = [fromHex(fixture['cm0']!), fromHex(fixture['cm1']!)];

      final plain = buildTransferWitness(
        tokenId: 1,
        nk: nk,
        inputs: [note0, note1],
        outputs: [out0, out1],
        leaves: leaves,
      );
      expect(plain.statement.mode, modeTransfer);
      expect(plain.statement.exitRecipient, 0);

      final product = buildTransferWitness(
        tokenId: 1,
        nk: nk,
        inputs: [note0, note1],
        outputs: [out0, out1],
        leaves: leaves,
        productId: 42,
      );
      expect(product.statement.mode, modeProduct);
      expect(product.statement.exitAmount, 0);
      expect(product.statement.exitRecipient, 42);
      expect(product.statement.commitments.length, 2);
      expect(
        () => buildTransferWitness(
          tokenId: 1,
          nk: nk,
          inputs: [note0, note1],
          outputs: [out0, out1],
          leaves: leaves,
          productId: 0,
        ),
        throwsArgumentError,
      );
    });
  });

  group('note ciphertext envelopes', () {
    test('encodes the plaintext layout the wallet contract pins', () {
      final encoded = encodeNotePlaintext(1, _output());
      expect(encoded.length, notePlaintextHeaderLen + memoB.length);
      expect(encoded[0], 1);
      expect(toHex(encoded.sublist(17, 49)), toHex(rcmB));
      expect(toHex(encoded.sublist(49, 81)), toHex(ownerB));
      expect(toHex(encoded.sublist(81, 113)), toHex(memoHashB));
      expect(encoded[113] | (encoded[114] << 8), memoB.length);
      expect(toHex(encoded.sublist(115)), toHex(memoB));

      final decoded = decodeNotePlaintext(encoded);
      expect(decoded.tokenId, 1);
      expect(decoded.value, BigInt.from(250));
      expect(toHex(decoded.memo), toHex(memoB));
    });

    test('round-trips a sealed output note', () async {
      final recipient = generateKemKeyPair(_fill(64, 7));
      final envelope = await sealOutputNote(1, _output(), recipient.publicKey);
      final note =
          await openOutputNote(envelope, recipient.secretKey, commitment);
      expect(note.tokenId, 1);
      expect(note.value, BigInt.from(250));
      expect(toHex(note.memoHash), toHex(memoHashB));
      expect(toHex(note.memo), toHex(memoB));
    });

    test('wrong key, tampering and a mismatched commitment fail closed',
        () async {
      final recipient = generateKemKeyPair(_fill(64, 8));
      final other = generateKemKeyPair(_fill(64, 9));
      final envelope = await sealOutputNote(1, _output(), recipient.publicKey);

      await expectLater(openOutputNote(envelope, other.secretKey, commitment),
          throwsA(anything));

      final tampered = Uint8List.fromList(envelope);
      tampered[tampered.length - 1] ^= 0x01;
      await expectLater(
          openOutputNote(tampered, recipient.secretKey, commitment),
          throwsA(anything));

      await expectLater(
        openOutputNote(envelope, recipient.secretKey, _fill(32, 0x44)),
        throwsA(isA<StateError>().having((e) => e.message, 'message',
            'envelope does not match the commitment')),
      );
    });

    test('syncNotes opens only this wallet\'s envelopes', () async {
      final recipient = generateKemKeyPair(_fill(64, 0x0a));
      final other = generateKemKeyPair(_fill(64, 0x0b));
      final ours = await sealOutputNote(1, _output(), recipient.publicKey);
      final theirs = await sealOutputNote(1, _output(), other.publicKey);

      final leaf = PoolLeafBytes(index: 0, commitment: toHex(commitment));
      final wallet = ConfidentialWallet(_FakeClient(
        leaves: PoolLeaves(
            count: 1,
            from: 0,
            leaves: [PoolLeaf(index: 0, commitment: toHex(commitment))]),
        notes: {
          toHex(commitment): [toHex(theirs), toHex(ours)],
        },
        leafCommitment: leaf.commitment,
      ));
      final notes = await wallet.syncNotes('MYRT', recipient.secretKey);
      expect(notes.length, 1);
      expect(notes[0].index, 0);
      expect(notes[0].value, BigInt.from(250));
      expect(toHex(notes[0].memoHash), toHex(memoHashB));
    });

    test('publishNotes seals to recipient and auditor, skipping zero outputs',
        () async {
      final recipient = generateKemKeyPair(_fill(64, 0x0c));
      final auditor = generateKemKeyPair(_fill(64, 0x0d));
      final calls = <({String commitment, List<String> envelopes})>[];
      final wallet = ConfidentialWallet(_FakeClient(
        onNotes: (params) {
          calls.add((
            commitment: params['commitment'] as String,
            envelopes: (params['envelopes'] as List).cast<String>(),
          ));
        },
      ));
      final dummy = OutputNote(
        value: BigInt.zero,
        rcm: _fill(32, 0x55),
        owner: ownerB,
        memoHash: Uint8List(32),
      );

      await wallet.publishNotes('MYRT', 1, [_output(), dummy],
          recipientPk: recipient.publicKey, auditorPk: auditor.publicKey);

      expect(calls.length, 1);
      expect(calls[0].commitment, toHex(commitment));
      expect(calls[0].envelopes.length, 2);

      final auditNote = await openOutputNote(
          fromHex(calls[0].envelopes[1]), auditor.secretKey, commitment);
      expect(auditNote.value, BigInt.from(250));
    });
  });
}

/// Minimal fake SierpinskiClient for the confidential-wallet sync/publish tests.
/// Extends the real client but overrides only what the tests need by pointing
/// at a MockClient-backed HTTP; `getPoolLeaves`/`getNoteCiphertexts` etc. are
/// intercepted through the RPC layer below.
class _FakeClient extends SierpinskiClient {
  final PoolLeaves? leaves;
  final Map<String, List<String>>? notes;
  final String? leafCommitment;
  final void Function(Map<String, dynamic> params)? onNotes;

  _FakeClient({this.leaves, this.notes, this.leafCommitment, this.onNotes})
      : super(const SierpinskiClientConfig(nodeUrl: 'http://localhost'));

  @override
  Future<T> rpc<T>(String method, [Object? params]) async {
    final p =
        params is Map ? Map<String, dynamic>.from(params) : <String, dynamic>{};
    switch (method) {
      case 'getPoolLeaves':
        final l = leaves!;
        final map = {
          'count': l.count,
          'from': l.from,
          'leaves': [
            for (final leaf in l.leaves)
              {'index': leaf.index, 'commitment': leaf.commitment}
          ]
        };
        return map as T;
      case 'getNoteCiphertext':
        if (p.containsKey('commitments')) {
          final list = (p['commitments'] as List).cast<String>();
          return {
            'notes': [
              for (final c in list)
                {'commitment': c, 'envelopes': notes?[c] ?? const []}
            ],
          } as T;
        }
        return {
          'commitment': leafCommitment,
          'envelopes': notes?[leafCommitment] ?? const [],
        } as T;
      case 'submitNotes':
        onNotes?.call(p);
        return {
          'status': 'ok',
          'commitment': p['commitment'],
          'envelopes': (p['envelopes'] as List).length
        } as T;
      default:
        throw UnsupportedError(method);
    }
  }
}

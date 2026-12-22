import 'dart:convert';
import 'dart:typed_data';

import 'package:blake3_dart/blake3_dart.dart';
import 'package:sierpinskichain_sdk/sierpinskichain_sdk.dart';
import 'package:test/test.dart';

const _owner = '1Am2JgpMyK9aGs4oe8kW5xQ6kr8XA5wtHRcahTvF1oSF.sp';
const _contract = '8B7AaEZ6Dv9gSjRzGdtgBCBbJ9j7CnnHH5XKcsf7B5gD.sp';

BigInt _u64At(List<int> buf, int pos) {
  var out = BigInt.zero;
  for (var i = 7; i >= 0; i--) {
    out = (out << 8) | BigInt.from(buf[pos + i]);
  }
  return out;
}

void main() {
  group('delegated contract-write sessions', () {
    test('delegate preimage matches the node string', () {
      final msg = contractDelegateCallMessage(
          7, _owner, 'c.sp', 'sendOne', 'a|1|hi', 1700000000000, 9);
      expect(utf8.decode(msg),
          'spc-contract-call-delegate-v1|7|$_owner|c.sp|sendOne|a|1|hi|1700000000000|9');
    });

    test('grant op layout matches families/delegates.zig', () {
      final pk = Uint8List(32)..fillRange(0, 32, 0x11);
      const method = 'sendOne';
      final expiry = 1000000 + maxGrantLifetimeMs;
      final op = encodeDelegateGrantOp(
        owner: _owner,
        delegatePubkey: pk,
        contract: _contract,
        method: method,
        expiryMs: expiry,
        maxUses: 5,
        grantNonce: 3,
      );
      expect(op.sublist(0, 8), equals(_le(addressToPrincipal(_owner))));
      expect(op.sublist(8, 40), equals(blake3(pk)));
      expect(op[40], 1);
      expect(op[41], _contract.length);
      expect(utf8.decode(op.sublist(42, 42 + _contract.length)), _contract);
      final mpos = 42 + _contract.length;
      expect(op[mpos], method.length);
      expect(
          utf8.decode(op.sublist(mpos + 1, mpos + 1 + method.length)), method);
      final epos = mpos + 1 + method.length;
      expect(_u64At(op, epos), BigInt.from(expiry));
      expect(_u64At(op, epos + 8), BigInt.from(5));
      expect(_u64At(op, epos + 16), BigInt.from(3));
      expect(op.length, epos + 24);
    });

    test('grant id derivation is stable and order-bound', () {
      final pk = Uint8List(32)..fillRange(0, 32, 0x11);
      final id = deriveGrantId(_owner, pk, 'c.sp', 'sendOne');
      expect(id, deriveGrantId(_owner, pk, 'c.sp', 'sendOne'));
      expect(id, isNot(deriveGrantId(_owner, pk, 'c.sp', 'send')));
      expect(id, isNot(deriveGrantId(_owner, pk, 'c.spx', 'sendOne')));
      expect(id, isNot(BigInt.zero));
    });

    test('revoke op carries grant_id at [40..48]', () {
      final op = encodeDelegateRevokeOp(_owner, BigInt.parse('19876543210'));
      expect(op.length, 48);
      expect(_u64At(op, 0), addressToPrincipal(_owner));
      expect(_u64At(op, 40), BigInt.parse('19876543210'));
    });
  });

  group('storage delegate scope', () {
    test('storage preimage matches the node spc-storage-delegate-v1 string',
        () {
      final msg = storageDelegateCallMessage(
          7, _owner, 'storagePut', 'put|id|1|0|0|o|d', 1700000000000, 5);
      expect(utf8.decode(msg),
          'spc-storage-delegate-v1|7|$_owner|storagePut|put|id|1|0|0|o|d|1700000000000|5');
    });

    test('scope sentinel is the literal "storage"', () {
      expect(storageDelegateScope, 'storage');
    });

    test('storagePut args are canonical and change with the payload', () {
      final id = List.filled(64, 'a').join();
      final a1 = storageDelegateArgsPut(
          idHex: id,
          k: 1,
          p: 0,
          pinned: false,
          owner: _owner,
          shards: [
            [104, 105]
          ]);
      expect(
          a1,
          'put|$id|1|0|0|$_owner|${storageShardsDigestHex([
                [104, 105]
              ])}');
      final a2 = storageDelegateArgsPut(
          idHex: id,
          k: 1,
          p: 0,
          pinned: true,
          owner: _owner,
          shards: [
            [104, 105]
          ]);
      expect(a2, isNot(a1));
    });

    test('storageDelete args are canonical', () {
      final id = List.filled(64, 'b').join();
      expect(storageDelegateArgsDelete(id), 'del|$id');
    });
  });
}

Uint8List _le(BigInt value) {
  var x = value;
  final out = Uint8List(8);
  for (var i = 0; i < 8; i++) {
    out[i] = (x & BigInt.from(0xff)).toInt();
    x >>= 8;
  }
  return out;
}

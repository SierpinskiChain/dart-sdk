import 'dart:typed_data';

import 'package:crypto/crypto.dart' show sha256;
import 'package:sierpinskichain_sdk/sierpinskichain_sdk.dart';
import 'package:test/test.dart';

Uint8List seed0to31() => Uint8List.fromList(List.generate(32, (i) => i));

void main() {
  pqKatTests();

  group('BIP39 (English)', () {
    test('all-zero 128-bit entropy produces the Trezor mnemonic + seed', () {
      final phrase = entropyToMnemonicBip39(Uint8List(16));
      expect(
        phrase,
        'abandon abandon abandon abandon abandon abandon abandon abandon '
        'abandon abandon abandon about',
      );
      expect(mnemonicToEntropyBip39(phrase), Uint8List(16));
      expect(
        toHex(mnemonicToSeedBip39(phrase, 'TREZOR')),
        'c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e5349553'
        '1f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04',
      );
    });

    test('empty passphrase matches BIP39', () {
      final phrase = entropyToMnemonicBip39(Uint8List(16));
      expect(
        toHex(mnemonicToSeedBip39(phrase)),
        '5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc1'
        '9a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4',
      );
    });

    test('wordlist is canonical', () {
      expect(bip39WordList.length, 2048);
      expect(bip39WordList.first, 'abandon');
      expect(bip39WordList.last, 'zoo');
    });

    test('invalid checksum is rejected', () {
      expect(isValidBip39Mnemonic('abandon ' * 11 + 'abandon'), isFalse);
    });
  });

  group('legacy mnemonic', () {
    test('16-word round-trip and checksum word', () {
      final entropy = Uint8List(16);
      final words = entropyToMnemonic(entropy);
      expect(words.length, 16);
      expect(mnemonicToEntropy(words), entropy);
      final checked = entropyToMnemonicChecked(entropy);
      expect(checked.length, 17);
      expect(mnemonicToEntropyAny(checked), entropy);
      // A wrong checksum word is rejected.
      final bad = [...checked]..[16] = 'able';
      if (bad[16] != checked[16]) {
        expect(mnemonicToEntropyAny(bad), isNull);
      }
    });
  });

  group('SLIP-0010 + addresses', () {
    test('v2 address KAT matches the Zig implementation', () {
      expect(pubkeyToAddressV2(seed0to31()), '6twJ7NGdpFm73sgy4jbmtp.sp');
    });

    test('v1/v2 widths and validation', () {
      expect(isValidAddress('abcdef12ABCD.sp'), isTrue);
      expect(isValidAddress('1111111111111111111111.sp'), isTrue);
      expect(isValidAddress('DsjCjoYEQ5qd'), isFalse);
      expect(addressVersionOf('abcdef12ABCD.sp'), AddressVersion.v1);
      expect(
        addressVersionOf('1111111111111111111111.sp'),
        AddressVersion.v2,
      );
    });

    test('derivePath is deterministic', () {
      final seed = seedFromEntropy(Uint8List(16)..fillRange(0, 16, 7));
      final a = derivePath(seed, 0);
      final b = derivePath(seed, 0);
      expect(toHex(a.privateKey), toHex(b.privateKey));
      expect(toHex(a.chainCode), toHex(b.chainCode));
    });
  });

  group('domain preimages', () {
    test('v3 transfer preimage KAT matches the Zig vector', () {
      final msg = transferPreimageV3(
        BigInt.from(2),
        '8B7AaEZ6Dv9gSjRzGdtgBCBbJ9j7CnnHH5XKcsf7B5gD.sp',
        '745AyrpscQA7YSLD3o4FEoVSQp57eph494pwE9bigZeB.sp',
        BigInt.from(1000000),
        BigInt.from(7),
        2,
      );
      expect(
        toHex(msg),
        '5350432f7633010200000000000000022f3842374161455a3644763967536a52'
        '7a47647467424342624a396a37436e6e484835584b63736637423567442e7370'
        '2f37343541797270736351413759534c44336f3446456f56535170353765706834'
        '3934707745396269675a65422e737040420f00000000000700000000000000',
      );
    });
  });

  group('PQ (v3) wallet', () {
    test('address KATs match the specification', () {
      final seed = seed0to31();
      // ML-DSA-65 public key from the seed (the KAT seed doubles as Ed25519 pk).
      final (pk65, _) = pqKeyPairFromSeed(seed);
      final hybrid = Uint8List.fromList([...seed, ...pk65]);

      expect(addressV3(PqAlg.ed25519, seed),
          '8B7AaEZ6Dv9gSjRzGdtgBCBbJ9j7CnnHH5XKcsf7B5gD.sp');
      expect(addressV3(PqAlg.mldsa65, pk65),
          '745AyrpscQA7YSLD3o4FEoVSQp57eph494pwE9bigZeB.sp');
      expect(addressV3(PqAlg.hybridEd25519Mldsa65, hybrid),
          'HGu5FQ9mxrbSjGHEaAHJWMV3FiuvjsNwZAixDuNkRJNS.sp');
    });

    test('v3 contract address KAT binds the salt', () {
      final pk = Uint8List(32)..fillRange(0, 32, 0x09);
      final addr = contractAddressV3(PqAlg.ed25519, pk, 'MYRT');
      expect(addr, '1Am2JgpMyK9aGs4oe8kW5xQ6kr8XA5wtHRcahTvF1oSF.sp');
      expect(addr.length, 47);
      expect(contractAddressV3(PqAlg.ed25519, pk, 'AUGR'), isNot(addr));
    });

    test('HdWallet v3 default signs with a hybrid envelope that verifies',
        () async {
      final w = HdWallet.fromEntropy(Uint8List(16)..fillRange(0, 16, 7));
      expect(w.addressVersion, 3);
      final addr = await w.address(0);
      expect(addr.length, 47);
      expect(addr.endsWith('.sp'), isTrue);

      final to = await w.address(1);
      final signed = await w.sign(0, to, BigInt.from(1000));
      expect(signed.from, addr);
      expect(signed.sigVersion, 3);
      expect(signed.alg, PqAlg.hybridEd25519Mldsa65);
      expect(signed.signature.length, (64 + 3309) * 2);

      final tx = PqSignedTx(
        from: signed.from,
        to: signed.to,
        amount: signed.amount,
        nonce: signed.nonce,
        signature: signed.signature,
        pubkey: signed.pubkey,
        sigVersion: signed.sigVersion!,
        alg: signed.alg!,
      );
      expect(await verifyTransferPq(tx), isTrue);
    });

    test('v1 wallet still derives the 15-char address', () async {
      final w =
          HdWallet.fromEntropy(Uint8List(16)..fillRange(0, 16, 7), version: 1);
      expect(w.addressVersion, 1);
      expect((await w.address(0)).length, 15);
    });
  });

  group('KEM wrap (ML-KEM-768)', () {
    test('wrap/unwrap round-trips', () async {
      final kp = generateKemKeyPair(Uint8List(64)..fillRange(0, 64, 3));
      expect(kp.publicKey.length, 1184);
      expect(kp.secretKey.length, 2400);
      final secret = Uint8List.fromList([1, 2, 3, 4, 5]);
      final env = await wrapSecret(kp.publicKey, secret);
      expect(envelopePlaintextLen(env), 5);
      final out = await unwrapSecret(kp.secretKey, env);
      expect(out, secret);
    });
  });
}

// ── Post-quantum known-answer tests (match sdk/ts/src/pq-kat.test.ts) ─────────
void pqKatTests() {
  group('PQ KATs (match the Zig implementation)', () {
    test('ML-DSA-65 keygen + deterministic signature', () async {
      final seed = seed0to31();
      final msg = Uint8List.fromList('sierpinski-pq-kat-v1'.codeUnits);
      final (pk, sk) = pqKeyPairFromSeed(seed);
      final sig = pqSign(PqParam.mldsa65, msg, sk);
      expect(pk.length, 1952);
      expect(sig.length, 3309);
      // sha256 digests from the TS/Zig KAT (same artifacts).
      const d = sha256;
      expect(toHex(d.convert(pk).bytes),
          'd666806e11cee19a7c989f7445f90dd419cf4d2d51db8c0fdb4c0f0a542238c9');
      expect(toHex(d.convert(sig).bytes),
          '9b120996291d5629af4e8b83b9410f74e4f4ecca912b319d833478364398df66');
      expect(pqVerify(PqParam.mldsa65, sig, msg, pk), isTrue);
    });

    test('ML-KEM-768 keygen + deterministic encapsulation', () {
      final seed = Uint8List.fromList(List.generate(64, (i) => i + 1));
      final encSeed = Uint8List.fromList(List.generate(32, (i) => i ^ 0xa5));
      final (pk, sk) = mlKem768FromSeed(seed);
      final (ct, ss) = mlKem768Encapsulate(pk, encSeed);
      const d = sha256;
      expect(pk.length, 1184);
      expect(ct.length, 1088);
      expect(ss.length, 32);
      expect(toHex(d.convert(pk).bytes),
          'db4782927013b79c13111f87949d9c9d39ca8c25dd52155d98d6e7f2bad55087');
      expect(toHex(d.convert(ct).bytes),
          'd6eb2dbd05358a87e33906b1871fcf8f083b0866e1ee4f6d44df5bcbf92c19ee');
      expect(toHex(d.convert(ss).bytes),
          'a7dfa38db7ef16817d2bd3cd006a4a490e4d8e52345986e336641daa08044229');
      expect(toHex(mlKem768Decapsulate(sk, ct)), toHex(ss));
    });
  });
}

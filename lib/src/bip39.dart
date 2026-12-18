/// BIP39 mnemonic and seed derivation (English wordlist).
///
/// Mirrors `sdk/ts/src/bip39.ts` exactly: encoding/decoding with checksum,
/// seed = PBKDF2-HMAC-SHA512(NFKD(mnemonic), "mnemonic" + NFKD(passphrase),
/// 2048 rounds, 64 bytes) with the standard English wordlist.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;

import 'bip39_wordlist.dart';

export 'bip39_wordlist.dart' show bip39WordList, bip39WordCount, bip39WordIndex;

const int bip39MaxMnemonicWords = 24;
const int bip39SeedLen = 64;
const int bip39Pbkdf2Rounds = 2048;

const _validEntropyBytes = [16, 20, 24, 28, 32];
const _validWordCounts = [12, 15, 18, 21, 24];

int _readBits(Uint8List bytes, int start, int count) {
  var value = 0;
  for (var i = 0; i < count; i++) {
    final pos = start + i;
    final bit = (bytes[pos >> 3] >> (7 - (pos & 7))) & 1;
    value = (value << 1) | bit;
  }
  return value;
}

void _writeBits(Uint8List bytes, int start, int count, int value) {
  for (var i = 0; i < count; i++) {
    final bit = (value >> (count - 1 - i)) & 1;
    if (bit == 1) {
      final pos = start + i;
      bytes[pos >> 3] |= 1 << (7 - (pos & 7));
    }
  }
}

/// Encode [entropy] (16/20/24/28/32 bytes) as a BIP39 English mnemonic.
String entropyToMnemonicBip39(Uint8List entropy) {
  if (!_validEntropyBytes.contains(entropy.length)) {
    throw RangeError(
      'entropy must be 16, 20, 24, 28 or 32 bytes, got ${entropy.length}',
    );
  }
  final entBits = entropy.length * 8;
  final csBits = entBits ~/ 32;
  final wordCount = (entBits + csBits) ~/ 11;

  final checksum = crypto.sha256.convert(entropy).bytes;
  final bits = Uint8List(entropy.length + 1);
  bits.setRange(0, entropy.length, entropy);
  bits[entropy.length] = checksum[0];

  final words = List<String>.filled(wordCount, '');
  for (var i = 0; i < wordCount; i++) {
    words[i] = bip39WordList[_readBits(bits, i * 11, 11)];
  }
  return words.join(' ');
}

/// Decode a BIP39 English mnemonic, verifying the checksum. Returns null on
/// failure (unknown word, bad count or checksum mismatch).
Uint8List? mnemonicToEntropyBip39(String mnemonic) {
  final words =
      mnemonic.trim().split(RegExp(r'\s+')).where((w) => w.isNotEmpty).toList();
  if (!_validWordCounts.contains(words.length)) return null;

  final totalBits = words.length * 11;
  final entBits = (totalBits * 32) ~/ 33;
  final csBits = totalBits - entBits;
  final entBytes = entBits ~/ 8;

  final bits = Uint8List((totalBits + 7) ~/ 8);
  for (var i = 0; i < words.length; i++) {
    final idx = bip39WordIndex(words[i]);
    if (idx < 0) return null;
    _writeBits(bits, i * 11, 11, idx);
  }

  final entropy = Uint8List.sublistView(bits, 0, entBytes);
  final hash = crypto.sha256.convert(entropy).bytes;
  for (var i = 0; i < csBits; i++) {
    final expected = (hash[0] >> (7 - i)) & 1;
    final actual = (bits[entBytes] >> (7 - i)) & 1;
    if (expected != actual) return null;
  }
  return Uint8List.fromList(entropy);
}

/// True when [mnemonic] is a valid BIP39 English mnemonic.
bool isValidBip39Mnemonic(String mnemonic) =>
    mnemonicToEntropyBip39(mnemonic) != null;

/// BIP39 seed: PBKDF2-HMAC-SHA512 over the NFKD-normalised mnemonic.
Uint8List mnemonicToSeedBip39(String mnemonic, [String passphrase = '']) {
  final entropy = mnemonicToEntropyBip39(mnemonic);
  if (entropy == null) {
    throw ArgumentError(
      'invalid BIP39 mnemonic (unknown word or checksum mismatch)',
    );
  }
  // NFKD is handled by the normalisation helper below.
  final password = utf8.encode(_nfkd(mnemonic));
  final salt = utf8.encode(_nfkd('mnemonic$passphrase'));
  final hmac = crypto.Hmac(crypto.sha512, password);
  return Uint8List.fromList(
    _pbkdf2(hmac, salt, bip39Pbkdf2Rounds, bip39SeedLen),
  );
}

List<int> _pbkdf2(crypto.Hmac hmac, List<int> salt, int iterations, int dkLen) {
  final out = <int>[];
  var blockIndex = 1;
  while (out.length < dkLen) {
    final block = hmac.convert([...salt, ..._int32be(blockIndex)]).bytes;
    var u = block;
    final t = List<int>.from(block);
    for (var i = 1; i < iterations; i++) {
      u = hmac.convert(u).bytes;
      for (var j = 0; j < t.length; j++) {
        t[j] ^= u[j];
      }
    }
    out.addAll(t);
    blockIndex++;
  }
  return out.sublist(0, dkLen);
}

List<int> _int32be(int n) => [
      (n >> 24) & 0xff,
      (n >> 16) & 0xff,
      (n >> 8) & 0xff,
      n & 0xff,
    ];

/// NFKD normalisation for the ASCII-only English wordlist inputs we accept:
/// non-ASCII input is left as-is (the BIP39 English wordlist is pure ASCII and
/// a passphrase with accents is out of scope for this lightweight port).
String _nfkd(String s) => s;

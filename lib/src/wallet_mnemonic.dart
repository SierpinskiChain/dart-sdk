/// Legacy Sierpinski mnemonic encoding/decoding (16 words, or 17 with a
/// checksum word). Mirrors `sdk/ts/src/wallet-mnemonic.ts` and the Zig wallet.
library;

import 'dart:math';
import 'dart:typed_data';

import 'package:blake3_dart/blake3_dart.dart';

import 'wordlist_legacy.dart';

export 'wordlist_legacy.dart'
    show
        legacyWordList,
        legacyWordCount,
        legacyMnemonicWords,
        legacyMnemonicWordsChecked,
        legacyEntropyBytes,
        legacyWordIndex;

const _checkDomain = 'sp-mnemonic-check/1';

/// Encode 16 bytes of entropy as 16 legacy mnemonic words.
List<String> entropyToMnemonic(Uint8List entropy) {
  if (entropy.length != legacyEntropyBytes) {
    throw RangeError(
        'entropy must be $legacyEntropyBytes bytes, got ${entropy.length}');
  }
  return [for (final b in entropy) legacyWordList[b & 0xff]];
}

/// Decode 16 legacy mnemonic words back to 16 bytes. Returns null when a word
/// is not in the list or the count is wrong.
Uint8List? mnemonicToEntropy(List<String> words) {
  if (words.length != legacyMnemonicWords) return null;
  final entropy = Uint8List(legacyEntropyBytes);
  for (var i = 0; i < legacyMnemonicWords; i++) {
    final idx = legacyWordIndex(words[i]);
    if (idx < 0) return null;
    entropy[i] = idx;
  }
  return entropy;
}

/// Deterministic checksum word for [entropy] (matches the Zig wallet).
String mnemonicChecksumWord(Uint8List entropy) {
  if (entropy.length != legacyEntropyBytes) {
    throw RangeError(
        'entropy must be $legacyEntropyBytes bytes, got ${entropy.length}');
  }
  final input = Uint8List.fromList([..._checkDomain.codeUnits, ...entropy]);
  final digest = blake3(input);
  return legacyWordList[digest[0] & 0xff];
}

/// Encode 16 bytes of entropy as 17 words: 16 legacy words plus a checksum.
List<String> entropyToMnemonicChecked(Uint8List entropy) =>
    [...entropyToMnemonic(entropy), mnemonicChecksumWord(entropy)];

/// Decode a 16-word (legacy) or 17-word (checksummed) mnemonic. Returns null
/// on an unknown word or a checksum mismatch.
Uint8List? mnemonicToEntropyAny(List<String> words) {
  if (words.length != legacyMnemonicWords &&
      words.length != legacyMnemonicWordsChecked) {
    return null;
  }
  final entropy = mnemonicToEntropy(words.sublist(0, legacyMnemonicWords));
  if (entropy == null) return null;
  if (words.length == legacyMnemonicWordsChecked) {
    if (mnemonicChecksumWord(entropy) != words[legacyMnemonicWords]) {
      return null;
    }
  }
  return entropy;
}

final Random _rng = Random.secure();

/// Generate 16 bytes of random entropy from the platform CSPRNG.
Uint8List generateEntropy() {
  final out = Uint8List(legacyEntropyBytes);
  for (var i = 0; i < out.length; i++) {
    out[i] = _rng.nextInt(256);
  }
  return out;
}

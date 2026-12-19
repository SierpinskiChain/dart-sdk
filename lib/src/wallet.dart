/// HdWallet — high-level wallet class mirroring `sdk/ts/src/wallet-core.ts`.
///
/// All key derivation is deterministic and byte-for-byte compatible with the
/// Zig wallet and the TypeScript SDK.
library;

import 'dart:math';
import 'dart:typed_data';

import 'bip39.dart';
import 'bytes.dart';
import 'domain.dart';
import 'wallet_mnemonic.dart';
import 'wallet_pq.dart' as pq;
import 'wallet_transaction.dart';
import 'wallet_slip0010.dart' as slip;

const int _maxAccounts = 64;

/// How a wallet's 64-byte seed is derived from its mnemonic.
enum SeedFormat {
  /// `HMAC-SHA512("Sierpinski seed v1", 16-byte entropy)` — existing wallets.
  legacySpV1,

  /// `PBKDF2-HMAC-SHA512(NFKD(mnemonic), "mnemonic"+passphrase, 2048)`.
  bip39,
}

/// A derived account key for the wallet.
class AccountKey {
  final slip.HdKey key;
  final String address;
  final Uint8List publicKey;
  const AccountKey(
      {required this.key, required this.address, required this.publicKey});
}

final Random _rng = Random.secure();

Uint8List _randomBytes(int n) {
  final out = Uint8List(n);
  for (var i = 0; i < n; i++) {
    out[i] = _rng.nextInt(256);
  }
  return out;
}

class HdWallet {
  final Uint8List _entropy;
  final int _addressVersion;
  final SeedFormat _seedFormat;
  final String _bip39Passphrase;
  final Map<int, slip.HdKey> _keys = {};
  final Map<int, pq.PqKey> _pqKeys = {};
  final Map<int, Uint8List> _pkCache = {};
  final Map<int, String> _addrCache = {};
  Uint8List? _seedCache;
  int _nonce = 0;

  HdWallet._(
    Uint8List entropy,
    int version,
    SeedFormat seedFormat,
    String passphrase,
  )   : _entropy = Uint8List.fromList(entropy),
        _addressVersion = version,
        _seedFormat = seedFormat,
        _bip39Passphrase = passphrase;

  /// Address width used for derivation/signing (1 = 12 chars, 2 = 22, 3 = 44).
  int get addressVersion => _addressVersion;

  /// Seed derivation format.
  SeedFormat get seedFormat => _seedFormat;

  bool get isBip39 => _seedFormat == SeedFormat.bip39;

  // ── Factories ─────────────────────────────────────────────────────────────

  /// Create a new wallet: BIP39, **24 words (256-bit)** entropy, v3 addresses.
  static HdWallet generate({int version = 3}) =>
      generateBip39(version: version);

  /// Create a new legacy-format wallet (16 words + 17th checksum).
  static HdWallet generateLegacy({int version = 3}) =>
      HdWallet._(generateEntropy(), version, SeedFormat.legacySpV1, '');

  /// Create a new BIP39 wallet: **24 words (256-bit)** by default.
  /// `entropyBytes: 16` gives the 12-word (128-bit) option.
  static HdWallet generateBip39({
    int version = 3,
    int entropyBytes = 32,
    String passphrase = '',
  }) {
    final entropy = _randomBytes(entropyBytes);
    return fromBip39Entropy(entropy, version: version, passphrase: passphrase);
  }

  /// Restore from any supported mnemonic: 16/17-word legacy or 12–24-word
  /// BIP39. The format is detected and recorded.
  static HdWallet? fromMnemonic(
    List<String> words, {
    int version = 3,
    String passphrase = '',
  }) {
    final legacy = mnemonicToEntropyAny(words);
    if (legacy != null) {
      return HdWallet._(legacy, version, SeedFormat.legacySpV1, '');
    }
    final entropy = mnemonicToEntropyBip39(words.join(' '));
    if (entropy != null) {
      return HdWallet._(entropy, version, SeedFormat.bip39, passphrase);
    }
    return null;
  }

  /// Restore a BIP39 wallet explicitly (12/15/18/21/24 words).
  static HdWallet? fromBip39Mnemonic(
    List<String> words, {
    int version = 3,
    String passphrase = '',
  }) {
    final entropy = mnemonicToEntropyBip39(words.join(' '));
    if (entropy == null) return null;
    return HdWallet._(entropy, version, SeedFormat.bip39, passphrase);
  }

  /// Create a wallet from raw 16-byte legacy entropy.
  static HdWallet fromEntropy(Uint8List entropy, {int version = 3}) {
    if (entropy.length != legacyEntropyBytes) {
      throw RangeError('entropy must be 16 bytes');
    }
    return HdWallet._(entropy, version, SeedFormat.legacySpV1, '');
  }

  /// Create a wallet from raw BIP39 entropy (16/20/24/28/32 bytes).
  static HdWallet fromBip39Entropy(
    Uint8List entropy, {
    int version = 3,
    String passphrase = '',
  }) {
    if (![16, 20, 24, 28, 32].contains(entropy.length)) {
      throw RangeError('BIP39 entropy must be 16, 20, 24, 28 or 32 bytes');
    }
    return HdWallet._(entropy, version, SeedFormat.bip39, passphrase);
  }

  /// Restore from a pre-derived 64-byte seed plus the entropy used for the
  /// mnemonic display.
  static HdWallet fromSeed(
    Uint8List seed,
    Uint8List entropy,
    SeedFormat seedFormat, {
    int version = 3,
  }) {
    if (seed.length != 64) throw RangeError('seed must be 64 bytes');
    final w = HdWallet._(entropy, version, seedFormat, '');
    w._seedCache = Uint8List.fromList(seed);
    return w;
  }

  // ── Mnemonic ─────────────────────────────────────────────────────────────

  /// The wallet's mnemonic words (BIP39 or legacy according to format).
  List<String> get mnemonicWords {
    if (_seedFormat == SeedFormat.bip39) {
      return entropyToMnemonicBip39(_entropy).split(' ');
    }
    return entropyToMnemonic(_entropy);
  }

  /// The mnemonic as a space-separated string.
  String get mnemonic => mnemonicWords.join(' ');

  /// The recommended backup phrase: the 17-word checksummed form for legacy
  /// wallets, or the BIP39 phrase (which has its own checksum).
  List<String> get checkedMnemonicWords {
    if (_seedFormat == SeedFormat.bip39) return mnemonicWords;
    return entropyToMnemonicChecked(_entropy);
  }

  /// The recommended backup phrase as a string.
  String get checkedMnemonic => checkedMnemonicWords.join(' ');

  // ── Key / address derivation ──────────────────────────────────────────────

  Uint8List _seed() {
    if (_seedCache != null) return _seedCache!;
    final Uint8List seed;
    if (_seedFormat == SeedFormat.bip39) {
      seed = mnemonicToSeedBip39(
        entropyToMnemonicBip39(_entropy),
        _bip39Passphrase,
      );
    } else {
      seed = slip.seedFromEntropy(_entropy);
    }
    _seedCache = seed;
    return seed;
  }

  /// The derived 64-byte seed (a copy). Do not log or persist in plaintext.
  Uint8List get seed => Uint8List.fromList(_seed());

  /// Derive (and cache) the HD key for account [index].
  slip.HdKey deriveAccount(int index) {
    if (index >= _maxAccounts) {
      throw RangeError('index $index exceeds MAX_ACCOUNTS');
    }
    final cached = _keys[index];
    if (cached != null) return cached;
    final key = slip.derivePath(_seed(), index);
    _keys[index] = key;
    return key;
  }

  pq.PqKey _pqKey(int index) {
    final cached = _pqKeys[index];
    if (cached != null) return cached;
    final k = pq.derivePqKey(deriveAccount(index));
    _pqKeys[index] = k;
    return k;
  }

  Future<Uint8List> _publicKeyBytes(int index) async {
    final cached = _pkCache[index];
    if (cached != null) return cached;
    final edPk = await slip.toPublicKeyBytes(deriveAccount(index));
    final Uint8List out;
    if (_addressVersion != 3) {
      out = edPk;
    } else {
      final pqPk = _pqKey(index).publicKey;
      out = concatBytes([edPk, pqPk]);
    }
    _pkCache[index] = out;
    return out;
  }

  Future<String> _addressFor(int index) async {
    final cached = _addrCache[index];
    if (cached != null) return cached;
    final String addr;
    if (_addressVersion == 3) {
      addr = pq.addressV3(
          pq.PqAlg.hybridEd25519Mldsa65, await _publicKeyBytes(index));
    } else {
      final key = deriveAccount(index);
      addr = _addressVersion == 2
          ? await slip.toAddressV2(key)
          : await slip.toAddress(key);
    }
    _addrCache[index] = addr;
    return addr;
  }

  /// Return the .sp address for account [index].
  Future<String> address(int index) => _addressFor(index);

  /// Hex-encoded public key for account [index].
  Future<String> publicKey(int index) async =>
      toHex(await _publicKeyBytes(index));

  // ── Signing ──────────────────────────────────────────────────────────────

  /// Sign a transfer from account [fromIndex] to [to]. Returns a [SignedTx]
  /// ready for `SierpinskiClient.sendTransaction`.
  ///
  /// A v3 wallet signs with a hybrid PQ envelope; a v1/v2 wallet uses
  /// [signTransaction] with optional `{version: 2, chainId}`.
  Future<SignedTx> sign(
    int fromIndex,
    String to,
    BigInt amount, {
    SignOptions? opts,
  }) async {
    final optsResolved = opts ?? const SignOptions();
    final key = deriveAccount(fromIndex);
    final from = await _addressFor(fromIndex);
    _nonce++;
    if (_addressVersion == 3) {
      final signed = await pq.signTransferPq(
        key,
        from,
        to,
        amount,
        BigInt.from(_nonce),
        opts: pq.PqSignOptions(
          chainId: optsResolved.chainId,
          mode: optsResolved.version == sigVersionV4 ? 'pq-only' : 'hybrid',
        ),
      );
      return SignedTx(
        from: signed.from,
        to: signed.to,
        amount: signed.amount,
        nonce: signed.nonce,
        signature: signed.signature,
        pubkey: signed.pubkey,
        sigVersion: signed.sigVersion,
        alg: signed.alg,
      );
    }
    return signTransaction(key, from, to, amount, BigInt.from(_nonce),
        opts: optsResolved);
  }

  /// The next transfer nonce (after the last [sign]).
  int get nextNonce => _nonce + 1;

  /// Estimate fee for a transfer (fixed 1000 micro-SPC minimum fee).
  BigInt estimateFee(BigInt amount) => BigInt.from(1000);

  // ── Serialization ─────────────────────────────────────────────────────────

  /// Export mnemonic as newline-terminated space-separated words.
  String toFileString() => '${mnemonicWords.join(' ')}\n';

  /// Parse a wallet file string back into an HdWallet.
  static HdWallet? fromFileString(String content) {
    final words = content.trim().split(RegExp(r'\s+'));
    return HdWallet.fromMnemonic(words);
  }
}

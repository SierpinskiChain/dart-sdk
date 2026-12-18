/// SLIP-0010 hierarchical key derivation for ed25519, address derivation,
/// and the Ed25519 signing helpers — mirrors `sdk/ts/src/wallet-slip0010.ts`.
///
/// Derivation path: m/44'/709'/0'/0'/index' (all hardened, as SLIP-0010
/// requires for ed25519).
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:blake3_dart/blake3_dart.dart';
import 'package:crypto/crypto.dart' as crypto;
import 'package:cryptography/cryptography.dart' as cg;

import 'base58.dart';

const int hardened = 0x80000000;
const int coinType = 709; // Sierpinski BIP-44 coin type
const int addressLen = 15; // "xxxxxxxxxxxx.sp"
const int v2AddressLen = 22;
const int entropyBytes = 16;

/// A derived HD key: 32-byte ed25519 seed + 32-byte chain code.
class HdKey {
  final Uint8List privateKey;
  final Uint8List chainCode;

  const HdKey(this.privateKey, this.chainCode);
}

final cg.Ed25519 _ed = cg.Ed25519();

/// Derive the master key from a 64-byte seed (SLIP-0010, ed25519).
HdKey masterFromSeed(Uint8List seed) {
  final hmac = crypto.Hmac(crypto.sha512, utf8.encode('ed25519 seed'));
  final i = hmac.convert(seed).bytes;
  return HdKey(
    Uint8List.fromList(i.sublist(0, 32)),
    Uint8List.fromList(i.sublist(32, 64)),
  );
}

/// Derive a hardened child key. SLIP-0010 ed25519 only supports hardened.
HdKey deriveChild(HdKey parent, int index) {
  final hindex = (index | hardened) & 0xffffffff;
  final data = Uint8List(37);
  data[0] = 0x00;
  data.setRange(1, 33, parent.privateKey);
  final view = ByteData.sublistView(data);
  view.setUint32(33, hindex, Endian.big);
  final hmac = crypto.Hmac(crypto.sha512, parent.chainCode);
  final i = hmac.convert(data).bytes;
  return HdKey(
    Uint8List.fromList(i.sublist(0, 32)),
    Uint8List.fromList(i.sublist(32, 64)),
  );
}

/// Derive key at m/44'/709'/0'/0'/index'.
HdKey derivePath(Uint8List seed, int index) {
  final master = masterFromSeed(seed);
  final purpose = deriveChild(master, 44);
  final coin = deriveChild(purpose, coinType);
  final account = deriveChild(coin, 0);
  final change = deriveChild(account, 0);
  return deriveChild(change, index);
}

/// The 32-byte ed25519 public key for [key].
Future<Uint8List> toPublicKeyBytes(HdKey key) async {
  final kp = await _ed.newKeyPairFromSeed(key.privateKey);
  final ext = await kp.extract();
  return Uint8List.fromList(ext.publicKey.bytes);
}

/// Sign [message] with [key] (64-byte ed25519 signature).
Future<Uint8List> sign(HdKey key, Uint8List message) async {
  final kp = await _ed.newKeyPairFromSeed(key.privateKey);
  final sig = await _ed.sign(message, keyPair: kp);
  return Uint8List.fromList(sig.bytes);
}

/// Verify an ed25519 signature.
Future<bool> verify(
  Uint8List signature,
  Uint8List message,
  Uint8List publicKey,
) {
  return _ed.verify(
    message,
    signature: cg.Signature(signature,
        publicKey: cg.SimplePublicKey(publicKey, type: cg.KeyPairType.ed25519)),
  );
}

// ── Address derivation ───────────────────────────────────────────────────────

/// v1 address: Base58(Blake3(pubkey)[0..10]) truncated to 12 chars + ".sp".
String pubkeyToAddressV1(Uint8List pubkey) {
  final hash = blake3(pubkey);
  final b58 = base58Encode(hash.sublist(0, 10));
  return '${b58.length >= 12 ? b58.substring(0, 12) : b58}.sp';
}

/// v1 address for an HD key.
Future<String> toAddress(HdKey key) async =>
    pubkeyToAddressV1(await toPublicKeyBytes(key));

/// v2 address: Base58(Blake3("sierpinski-address-v2" || pubkey)[0..16]),
/// padded to 22 chars with '1', plus ".sp" (25 chars total).
String pubkeyToAddressV2(Uint8List pubkey) {
  final domain = utf8.encode('sierpinski-address-v2');
  final hash = blake3(Uint8List.fromList([...domain, ...pubkey]));
  final b58 = base58Encode(hash.sublist(0, 16));
  if (b58.length > v2AddressLen) {
    throw StateError('v2 address encoding too long');
  }
  return '${b58.padLeft(v2AddressLen, '1')}.sp';
}

/// v2 address for an HD key.
Future<String> toAddressV2(HdKey key) async =>
    pubkeyToAddressV2(await toPublicKeyBytes(key));

/// Address version used for newly created accounts.
enum AddressVersion { v1, v2, v3 }

/// Both v1 and v2 addresses for one public key.
class AddressAliases {
  final String v1;
  final String v2;
  const AddressAliases(this.v1, this.v2);
}

/// Both addresses for one public key (same key controls both).
AddressAliases addressAliases(Uint8List pubkey) => AddressAliases(
      pubkeyToAddressV1(pubkey),
      pubkeyToAddressV2(pubkey),
    );

/// 1 for a 15-char legacy address, 2 for 25, 3 for 47, null if malformed.
AddressVersion? addressVersionOf(String addr) {
  if (!isValidAddress(addr)) return null;
  if (addr.length == 15) return AddressVersion.v1;
  if (addr.length == 47) return AddressVersion.v3;
  return AddressVersion.v2;
}

/// Derived address for [key] at the requested width (v1/v2 only).
Future<String> toAddressVersioned(HdKey key, AddressVersion version) async {
  if (version == AddressVersion.v3) {
    throw ArgumentError(
        'v3 addresses are algorithm-tagged: use addressV3(alg, pk)');
  }
  return version == AddressVersion.v2 ? toAddressV2(key) : toAddress(key);
}

final RegExp _b58Body = RegExp(r'^[1-9A-HJ-NP-Za-km-z]+$');

/// True for a well-formed v1 (15), v2 (25) or v3 (47) `.sp` address.
bool isValidAddress(String addr) {
  if (!addr.endsWith('.sp')) return false;
  final body = addr.substring(0, addr.length - 3);
  if (!_b58Body.hasMatch(body)) return false;
  return body.length == 12 || body.length == v2AddressLen || body.length == 44;
}

/// Stretch 16-byte entropy to a 64-byte seed (matches the Zig wallet).
Uint8List seedFromEntropy(Uint8List entropy) {
  final hmac = crypto.Hmac(crypto.sha512, utf8.encode('Sierpinski seed v1'));
  return Uint8List.fromList(hmac.convert(entropy).bytes);
}

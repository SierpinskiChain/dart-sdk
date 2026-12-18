/// ML-KEM-768 at-rest secret wrapping — mirrors `sdk/ts/src/kem-wrap.ts` and
/// `zig/src/core/kem_wrap.zig`.
///
/// Envelope v1 (little-endian integers):
///   [0] version=1  [1] kem_id=1  [2..4] ct_len=1088  [4..8] pt_len
///   [8..8+ct] kem ciphertext  [..12] aes-gcm nonce  [..pt] ciphertext  [..16] tag
///
/// The AES-256-GCM key is HKDF-SHA256(shared_secret, salt=header). A fresh
/// encapsulation and nonce are used per wrap, so the key is one-time.
library;

import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:cryptography/cryptography.dart' as cg;
import 'package:pqcrypto/pqcrypto.dart';

import 'bytes.dart';

const int kemWrapVersion = 1;
const int kemIdMlkem768 = 1;
const int kemEkLen = 1184;
const int kemCtLen = 1088;
const int kemNonceLen = 12;
const int kemTagLen = 16;
const int kemHeaderLen = 8;
const int kemOverhead = kemHeaderLen + kemCtLen + kemNonceLen + kemTagLen;

/// ML-KEM-768 keygen seed length (d ‖ z).
const int kemKeygenSeedLen = 64;

const String _keyInfo = 'sierpinski-kem-wrap-v1 key';

/// An ML-KEM-768 keypair.
class KemKeyPair {
  final Uint8List publicKey;
  final Uint8List secretKey;
  const KemKeyPair({required this.publicKey, required this.secretKey});
}

final Random _rng = Random.secure();

Uint8List _randomBytes(int n) {
  final out = Uint8List(n);
  for (var i = 0; i < n; i++) {
    out[i] = _rng.nextInt(256);
  }
  return out;
}

final KyberKem _kyber = PqcKem.kyber768;

/// ML-KEM-768 keygen from a 64-byte seed `d ‖ z` (deterministic / KAT path).
(Uint8List, Uint8List) mlKem768FromSeed(Uint8List seed) =>
    _kyber.generateKeyPair(seed);

/// Deterministic ML-KEM-768 encapsulation from a 32-byte nonce.
(Uint8List, Uint8List) mlKem768Encapsulate(Uint8List pk, Uint8List nonce) =>
    _kyber.encapsulate(pk, nonce);

/// ML-KEM-768 decapsulation.
Uint8List mlKem768Decapsulate(Uint8List sk, Uint8List ct) =>
    _kyber.decapsulate(sk, ct);

/// Deterministic keypair for tests / reproducible provisioning.
KemKeyPair generateKemKeyPair([Uint8List? seed]) {
  final s = seed ?? _randomBytes(kemKeygenSeedLen);
  if (s.length != kemKeygenSeedLen) {
    throw ArgumentError('seed must be $kemKeygenSeedLen bytes');
  }
  final (pk, sk) = _kyber.generateKeyPair(s);
  return KemKeyPair(publicKey: pk, secretKey: sk);
}

Uint8List _buildHeader(int ptLen) {
  final h = Uint8List(kemHeaderLen);
  h[0] = kemWrapVersion;
  h[1] = kemIdMlkem768;
  final view = ByteData.sublistView(h);
  view.setUint16(2, kemCtLen, Endian.little);
  view.setUint32(4, ptLen, Endian.little);
  return h;
}

List<int> _hkdfSha256(Uint8List ikm, List<int> salt, List<int> info, int len) {
  final prk = crypto.Hmac(crypto.sha256, salt).convert(ikm).bytes;
  final out = <int>[];
  var t = <int>[];
  var counter = 1;
  while (out.length < len) {
    t = crypto.Hmac(crypto.sha256, prk).convert([...t, ...info, counter]).bytes;
    out.addAll(t);
    counter++;
  }
  return out.sublist(0, len);
}

Uint8List _deriveKey(Uint8List shared, Uint8List header) => Uint8List.fromList(
      _hkdfSha256(shared, header, utf8.encode(_keyInfo), 32),
    );

/// Plaintext length declared by a well-formed envelope, or null.
int? envelopePlaintextLen(Uint8List envelope) {
  if (envelope.length < kemOverhead) return null;
  if (envelope[0] != kemWrapVersion || envelope[1] != kemIdMlkem768) {
    return null;
  }
  final view = ByteData.sublistView(envelope);
  if (view.getUint16(2, Endian.little) != kemCtLen) return null;
  final ptLen = view.getUint32(4, Endian.little);
  return envelope.length == kemOverhead + ptLen ? ptLen : null;
}

/// Total envelope length for a plaintext of [plaintextLen] bytes.
int envelopeLen(int plaintextLen) => kemOverhead + plaintextLen;

/// Alias for [envelopeLen] matching the TS export name.
int kemEnvelopeLen(int plaintextLen) => envelopeLen(plaintextLen);

/// Alias for [envelopePlaintextLen] matching the TS export name.
int? kemEnvelopePlaintextLen(Uint8List envelope) =>
    envelopePlaintextLen(envelope);

final cg.AesGcm _aes = cg.AesGcm.with256bits();

/// Wrap [plaintext] to an ML-KEM-768 public key (1184 bytes).
Future<Uint8List> wrapSecret(Uint8List recipientPk, Uint8List plaintext) async {
  if (recipientPk.length != kemEkLen) {
    throw ArgumentError('public key must be $kemEkLen bytes');
  }
  final (cipherText, sharedSecret) = _kyber.encapsulate(recipientPk);
  final header = _buildHeader(plaintext.length);
  final nonce = _randomBytes(kemNonceLen);
  final keyBytes = _deriveKey(sharedSecret, header);
  final secretKey = cg.SecretKey(keyBytes);
  final box = await _aes.encrypt(
    plaintext,
    secretKey: secretKey,
    nonce: nonce,
    aad: header,
  );
  return concatBytes(
      [header, cipherText, nonce, box.cipherText, box.mac.bytes]);
}

/// Unwrap an envelope with the recipient ML-KEM-768 secret key.
Future<Uint8List> unwrapSecret(
    Uint8List recipientSk, Uint8List envelope) async {
  final ptLen = envelopePlaintextLen(envelope);
  if (ptLen == null) {
    throw ArgumentError('not a valid kem_wrap v1 envelope');
  }
  final header = sliceBytes(envelope, 0, kemHeaderLen);
  final cipherText =
      sliceBytes(envelope, kemHeaderLen, kemHeaderLen + kemCtLen);
  final nonceOff = kemHeaderLen + kemCtLen;
  final nonce = sliceBytes(envelope, nonceOff, nonceOff + kemNonceLen);
  final sealed = sliceBytes(envelope, nonceOff + kemNonceLen);
  final boxCipher = sealed.sublist(0, sealed.length - kemTagLen);
  final mac = sealed.sublist(sealed.length - kemTagLen);

  final sharedSecret = _kyber.decapsulate(recipientSk, cipherText);
  final keyBytes = _deriveKey(sharedSecret, header);
  final clear = await _aes.decrypt(
    cg.SecretBox(boxCipher, nonce: nonce, mac: cg.Mac(mac)),
    secretKey: cg.SecretKey(keyBytes),
    aad: header,
  );
  return Uint8List.fromList(clear);
}

/// Move a wrapped secret to a new recipient.
Future<Uint8List> rewrapSecret(
  Uint8List oldSk,
  Uint8List newPk,
  Uint8List envelope,
) async {
  final plaintext = await unwrapSecret(oldSk, envelope);
  try {
    return await wrapSecret(newPk, plaintext);
  } finally {
    plaintext.fillRange(0, plaintext.length, 0);
  }
}

/// Base64 helpers for JSON transport.
String bytesToBase64(Uint8List bytes) => base64.encode(bytes);

/// Decode a base64 string to bytes.
Uint8List base64ToBytes(String b64) => Uint8List.fromList(base64.decode(b64));

/// Base58 encoding (Bitcoin alphabet) — used for Sierpinski `.sp` addresses.
library;

import 'dart:typed_data';

const String _alphabet =
    '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

/// Encode [bytes] as Base58, preserving leading zero bytes as `'1'`.
String base58Encode(List<int> bytes) {
  var n = BigInt.zero;
  for (final b in bytes) {
    n = (n << 8) | BigInt.from(b & 0xff);
  }
  var zeros = 0;
  while (zeros < bytes.length && (bytes[zeros] & 0xff) == 0) {
    zeros++;
  }
  final result = StringBuffer();
  while (n > BigInt.zero) {
    final rem = (n % BigInt.from(58)).toInt();
    result.write(_alphabet[rem]);
    n = n ~/ BigInt.from(58);
  }
  final sb = StringBuffer();
  for (var i = 0; i < zeros; i++) {
    sb.write('1');
  }
  final encoded = result.toString();
  // `result` was built least-significant first; reverse it.
  for (var i = encoded.length - 1; i >= 0; i--) {
    sb.write(encoded[i]);
  }
  return sb.toString();
}

/// Decode a Base58 string to bytes.
Uint8List base58Decode(String input) {
  var n = BigInt.zero;
  for (var i = 0; i < input.length; i++) {
    final idx = _alphabet.indexOf(input[i]);
    if (idx < 0) throw FormatException('invalid base58 character: ${input[i]}');
    n = n * BigInt.from(58) + BigInt.from(idx);
  }
  var zeros = 0;
  while (zeros < input.length && input[zeros] == '1') {
    zeros++;
  }
  final bytes = <int>[];
  while (n > BigInt.zero) {
    bytes.add((n & BigInt.from(0xff)).toInt());
    n = n >> 8;
  }
  final out = Uint8List(zeros + bytes.length);
  for (var i = 0; i < bytes.length; i++) {
    out[zeros + i] = bytes[bytes.length - 1 - i];
  }
  return out;
}

/// Byte helpers shared across the Sierpinski Dart SDK.
///
/// All wire values (signatures, public keys, public keys) are lowercase hex,
/// matching `sdk/ts` and the Zig node.
library;

import 'dart:typed_data';

const String _hexDigits = '0123456789abcdef';

/// Lowercase hex encoding of [bytes].
String toHex(List<int> bytes) {
  final out = StringBuffer();
  for (final b in bytes) {
    final v = b & 0xff;
    out.write(_hexDigits[(v >> 4) & 0x0f]);
    out.write(_hexDigits[v & 0x0f]);
  }
  return out.toString();
}

/// Decode a hex string (with or without `0x`). Throws [FormatException] on
/// an odd length or a non-hex character.
Uint8List fromHex(String hex) {
  var s = hex.startsWith('0x') || hex.startsWith('0X') ? hex.substring(2) : hex;
  if (s.length.isOdd) throw const FormatException('invalid hex string');
  final out = Uint8List(s.length ~/ 2);
  for (var i = 0; i < out.length; i++) {
    final hi = _hexVal(s.codeUnitAt(i * 2));
    final lo = _hexVal(s.codeUnitAt(i * 2 + 1));
    if (hi < 0 || lo < 0) throw const FormatException('invalid hex string');
    out[i] = (hi << 4) | lo;
  }
  return out;
}

int _hexVal(int c) {
  if (c >= 0x30 && c <= 0x39) return c - 0x30; // 0-9
  if (c >= 0x61 && c <= 0x66) return c - 0x61 + 10; // a-f
  if (c >= 0x41 && c <= 0x46) return c - 0x41 + 10; // A-F
  return -1;
}

/// Concatenate byte lists into a single [Uint8List].
Uint8List concatBytes(List<List<int>> parts) {
  var total = 0;
  for (final p in parts) {
    total += p.length;
  }
  final out = Uint8List(total);
  var off = 0;
  for (final p in parts) {
    out.setRange(off, off + p.length, p);
    off += p.length;
  }
  return out;
}

/// Constant-time byte comparison.
bool bytesEqual(List<int> a, List<int> b) {
  if (a.length != b.length) return false;
  var diff = 0;
  for (var i = 0; i < a.length; i++) {
    diff |= (a[i] ^ b[i]) & 0xff;
  }
  return diff == 0;
}

/// Little-endian 16-bit unsigned integer (2 bytes).
Uint8List u16le(int v) {
  final b = Uint8List(2);
  ByteData.sublistView(b).setUint16(0, v & 0xffff, Endian.little);
  return b;
}

/// Little-endian 64-bit unsigned integer (8 bytes).
Uint8List u64le(BigInt v) {
  final b = Uint8List(8);
  final view = ByteData.sublistView(b);
  view.setUint32(0, (v & BigInt.from(0xffffffff)).toInt(), Endian.little);
  view.setUint32(
      4, ((v >> 32) & BigInt.from(0xffffffff)).toInt(), Endian.little);
  return b;
}

/// Read a little-endian 64-bit unsigned integer from [bytes] at [offset].
BigInt readU64le(List<int> bytes, [int offset = 0]) {
  final view = ByteData.sublistView(Uint8List.fromList(bytes));
  final lo = view.getUint32(offset, Endian.little);
  final hi = view.getUint32(offset + 4, Endian.little);
  return (BigInt.from(hi) << 32) | BigInt.from(lo);
}

/// Copy [src] with an optional [start] and [end] into a fresh [Uint8List].
Uint8List sliceBytes(List<int> src, [int start = 0, int? end]) {
  final e = end ?? src.length;
  return Uint8List.fromList(src.sublist(start, e));
}

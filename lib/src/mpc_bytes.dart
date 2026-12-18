/// Small byte/base64 helpers shared by the MPC client, backup and WebAuthn
/// modules. Mirrors `sdk/ts/src/mpc-bytes.ts`.
library;

import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'mpc_types.dart';

final Random _rng = Random.secure();

/// [n] cryptographically secure random bytes.
Uint8List mpcRandomBytes(int n) {
  final out = Uint8List(n);
  for (var i = 0; i < n; i++) {
    out[i] = _rng.nextInt(256);
  }
  return out;
}

String mpcBytesToBase64(Uint8List bytes) => base64.encode(bytes);

Uint8List mpcBase64ToBytes(String value) {
  try {
    return Uint8List.fromList(base64.decode(value));
  } catch (_) {
    mpcFail('INVALID_ENVELOPE', 'value is not valid base64');
  }
}

String mpcBytesToBase64Url(Uint8List bytes) =>
    base64Url.encode(bytes).replaceAll('=', '');

/// A copy of [bytes] (plain Uint8List; helper mirroring TS `own`).
Uint8List ownBytes(Uint8List bytes) => Uint8List.fromList(bytes);

/// Concatenate byte parts.
Uint8List mpcConcatBytes(List<Uint8List> parts) {
  var len = 0;
  for (final p in parts) {
    len += p.length;
  }
  final out = Uint8List(len);
  var off = 0;
  for (final p in parts) {
    out.setRange(off, off + p.length, p);
    off += p.length;
  }
  return out;
}

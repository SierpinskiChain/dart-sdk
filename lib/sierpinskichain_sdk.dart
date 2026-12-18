/// Sierpinski Dart SDK — HD wallet, post-quantum signing, typed JSON-RPC
/// client, KYC helpers and ML-KEM-768 secret wrapping.
///
/// Byte-for-byte compatible with the TypeScript SDK (`sdk/ts`) and the Zig
/// node: same mnemonics, same SLIP-0010 derivation, same v1/v2/v3 addresses,
/// same signing preimages and the same PQ envelopes.
library;

export 'src/base58.dart';
export 'src/bip39.dart';
export 'src/bytes.dart';
export 'src/client.dart';
export 'src/domain.dart';
export 'src/kem_wrap.dart';
export 'src/kyc.dart';
export 'src/triwallet.dart';
// Web popup/redirect transport on web; a stub on other platforms.
export 'src/triwallet_transport_stub.dart'
    if (dart.library.js_interop) 'src/triwallet_web.dart';
export 'src/wallet.dart';
export 'src/wallet_mnemonic.dart';
export 'src/wallet_pq.dart';
export 'src/wallet_slip0010.dart';
export 'src/wallet_transaction.dart';

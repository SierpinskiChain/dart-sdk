# SierpinskiChain Dart SDK (`sierpinskichain_sdk`)

Pure-Dart SDK for the Sierpinski network: HD wallet (legacy + BIP39 mnemonics),
SLIP-0010 derivation, v1/v2/v3 `.sp` addresses, post-quantum (ML-DSA-65) hybrid
signing, typed JSON-RPC client, KYC helpers and ML-KEM-768 secret wrapping.

Byte-for-byte compatible with `sdk/ts` and the Zig node — the same mnemonics
restore the same wallet, and the cross-language known-answer tests (v2/v3
addresses, v3 transfer preimage, ML-DSA-65, ML-KEM-768, BIP39 seeds) pass.

## Install

From [pub.dev](https://pub.dev/packages/sierpinskichain_sdk):

```yaml
dependencies:
  sierpinskichain_sdk: ^1.23.0
```

Then `dart pub get`.

From a local checkout:

```yaml
dependencies:
  sierpinskichain_sdk:
    path: path/to/sdk/dart
```

## Quick start

```dart
import 'package:sierpinskichain_sdk/sierpinskichain_sdk.dart';

Future<void> main() async {
  // Create a v3 (post-quantum) wallet — BIP39 24 words (256-bit) by default.
  final wallet = HdWallet.generate();
  print(wallet.mnemonic);              // 24 words (256-bit BIP39)
  final address = await wallet.address(0); // 47-char v3 .sp address
  print(address);

  // Restore from a mnemonic (legacy 16/17-word or BIP39 12–24 words).
  final restored = HdWallet.fromMnemonic(wallet.mnemonicWords)!;
  assert(await restored.address(0) == address);
}
```

### RPC client

```dart
final client = SierpinskiClient(
  const SierpinskiClientConfig(
    nodeUrl: 'https://rpc.testnet.sierpinskichain.com',
    authToken: '…',
  ),
);

final info = await client.getNodeInfo();
final balance = await client.getBalance('alice.sp'); // BigInt (micro-SPC)
```

### Sign and send a transfer

```dart
final wallet = HdWallet.fromMnemonic(words)!;
final from = await wallet.address(0);
final to = await wallet.address(1);

// v3 wallets sign a hybrid Ed25519‖ML-DSA-65 envelope (sig_version 3, alg 4).
final tx = await wallet.sign(0, to, BigInt.from(1000));
final res = await client.sendTransaction(
  from: tx.from, to: tx.to,
  amount: tx.amount, nonce: tx.nonce,
  signature: tx.signature, pubkey: tx.pubkey,
  sigVersion: tx.sigVersion, alg: tx.alg,
);
print(res.txHash);
```

### KYC

```dart
final sbts = await client.getSbts('alice.sp');
final info = await resolveKyc(client, 'alice.sp');
```

### ML-KEM-768 secret wrapping

```dart
final kp = generateKemKeyPair();
final envelope = await wrapSecret(kp.publicKey, secretBytes);
final secret = await unwrapSecret(kp.secretKey, envelope);
```

### TriWallet (dApp wallet connector)

Connect a dApp to the TriWallet web wallet. On **web** a popup/redirect
transport is built in; elsewhere (Flutter, VM) pass your own transport
(WebView, deep link, …).

```dart
// Web: popup transport (exported only on web builds).
final connector = createWebTriWalletConnector();
final conn = await connector.connect(challenge: 'login-nonce');
final addr = conn.accounts.first;               // v3 `.sp` address
final sig = await connector.signMessage('hello'); // signature + pubkey (+ pq for v3)
final send = await connector.sendTransaction(
  TxParams(from: addr, to: 'ALfbrwqT2HAn.sp', amount: '1000'),
);
```

The protocol layer is transport-agnostic and exported everywhere:

```dart
// Any platform: supply a transport that sends a DappRequest and returns its result.
final connector = TriWalletConnector(
  transport: (request) async {...},
  origin: 'https://your-dapp.example',
);
```

The web transport is wired to `https://triwallet.org/dapp/connect`; the redirect
flow (`redirectConnect` / `redirectSignMessage` / `consumeWalletRedirect`) is
available on web too. Parsing/normalization is the same as the TS SDK:
`normalizeConnectResult`, `parseSignResult`, `parseSendResult`,
`addressAliasMap`, `resolveConnectedAddress`, `parseRedirectResponse`.

### Native dApp requests (deep link / App Link)

A native app declares `origin: "native:<app>"` + a `native_app` marker and
TriWallet answers over a deep link (`bisco://wallet-return?spc_response=…`):

```dart
final url = buildNativeRequestUrl(
  walletUrl: triWalletUrl,
  method: DappMethod.signMessage,
  params: [message],
  redirectUri: 'bisco://wallet-return',
  scheme: 'bisco',
  name: 'BISCO',
  rendezvous: 'https://bisco.cc/api/state',
  spcState: spcState, // from createGrantState(rendezvous, http: ...)
);
// When the app receives the deep link:
final res = parseNativeCallbackUrl(deepLink); // { id, result?, error? }
```

- `isNativeOrigin`, `schemeOf`, `isCustomSchemeUri` — the rules TriWallet
  applies (a custom-scheme `redirect_uri` only with a matching marker).
- `buildNativeRequestUrl(...)` — throws `ArgumentError` on a bad scheme or a
  mismatched/non-custom `redirect_uri`.
- `parseNativeResponse(spcResponse)` / `parseNativeCallbackUrl(url)` — read the
  `spc_response` from the deep link.
- `createGrantState(rendezvous, http:)` / `fetchGrantState(rendezvous, state,
  http:)` — the dApp-hosted grant rendezvous (`POST <rendezvous>` → `{state}`;
  TriWallet posts the grant to `<rendezvous>/<state>` and returns that id as
  `spc_grant_state`). `http` is your transport callback (tests pass a fake).

## Parity notes

- **Addresses**: v1 (15 chars), v2 (25), v3 (47, algorithm-tagged). A v3
  address commits to the hybrid Ed25519 ‖ ML-DSA-65 public key.
- **Signing**: v3 uses a hybrid envelope (`sig_version` 3, `alg` 4); a v1/v2
  wallet can still sign legacy (`signingBytes`) or v2 chain-bound
  (`signingBytesV2` with `chainId`).
- **PQ derivation**: ML-DSA has no SLIP-0010 lattice path; the ML-DSA seed is
  HKDF-SHA256(ed25519 key, salt `sierpinski-pq-mldsa-v1`, info `mldsa65`).
- **Wire format**: JSON-RPC 2.0 over HTTP at `<nodeUrl>/rpc`, bearer auth.
- **TriWallet**: same protocol, result normalization and v1→v2 alias map as
  `ts/sdk/src/triwallet.ts`; the popup/redirect transport is web-only.

## Module parity with `sdk/ts`

The Dart SDK mirrors the TypeScript SDK surface: wallet + PQ signing, typed
RPC client (including WebSocket subscriptions), KYC, ML-KEM wrapping, TriWallet,
Token/KV/Storage/AI/Contract clients, App Namespace (state + grant envelopes),
Confidential pool wallet, legacy/PQ migration planners and journals, and the
MPC/FROST suite (envelopes, client, backup kits, signer, WebAuthn PRF/passcode
sealed shares).

React-only helpers (`hooks.ts`, `triwallet-react.tsx`, `wallet-ui.tsx`) are not
applicable to Dart. Browser-only WebAuthn PRF calls are exported on web builds
via a conditional export and fail closed with `BACKEND_UNAVAILABLE` elsewhere.

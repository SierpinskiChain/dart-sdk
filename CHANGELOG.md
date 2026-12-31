# Changelog

## 1.25.0

### Added — native dApp requests to TriWallet (deep link / App Link)

A native app has no origin and no `postMessage`. It now declares
`origin: "native:<app>"` + a `native_app` marker, and TriWallet answers over a
deep link (`bisco://wallet-return?spc_response=…`). Mirrors the TypeScript
SDK's `triwallet` module:

- `isNativeOrigin`, `schemeOf`, `isCustomSchemeUri` — same rules TriWallet
  applies (a custom-scheme `redirect_uri` only with a matching marker).
- `buildNativeRequestUrl(walletUrl:, method:, params:, redirectUri:, scheme:,
  name:, rendezvous:, appId:, spcState:)` — build the native request URL;
  throws `ArgumentError` on a bad scheme or a mismatched/non-custom
  `redirect_uri`.
- `NativeAppMarker`, `NativeResponse`; `DappRequest` gained `nativeApp` and
  `spcState` (serialized as `native_app` / `spc_state`).
- `parseNativeResponse(spcResponse)` / `parseNativeCallbackUrl(url)` — read the
  `spc_response` from the deep link.
- `createGrantState(rendezvous, http:)` / `fetchGrantState(rendezvous, state,
  http:)` — the delegated-grant rendezvous. **The dApp hosts it**:
  `POST <rendezvous>` → `{state}`, pass it as `spc_state`; TriWallet posts the
  grant to `<rendezvous>/<state>` and returns the same id as `spc_grant_state`.

## 1.23.0

### Added — `getPeers()` live peer table

- `SierpinskiClient.getPeers(): Future<List<PeerInfo>>` — the node's live peer
  table: `{ id, host, port, status, connected, healthy, active, tip }`. Mirrors
  the TypeScript SDK's `getPeers()`.
- `PeerInfo` exported from the package root. `healthy` is the node's "is this
  node alive" answer (connected, or an active roster member participating in
  the committed consensus — a root node holds no socket to the leaf set, so
  `connected` alone marked healthy leaf nodes offline) and falls back to
  `connected` on nodes that predate the field; `active` marks a member of the
  active roster (seat holder/owner, or a staked leaf set).

## 1.22.0

### Fixed — RPC URL normalization

- `SierpinskiClientConfig.nodeUrl` is normalised: a trailing `/` and a trailing
  `/rpc` are stripped, so an old-style endpoint (`https://host/rpc`) no longer
  yields `…/rpc/rpc` (404). The client appends `/rpc` itself, and the derived
  `/ws` URL uses the normalised base too.
- `ContractClient` derives its default `/ws` URL from the normalised base.
- Docs: examples now use the single public front
  `https://rpc.testnet.sierpinskichain.com` (base URL); the retired
  `rpc1.testnet` host is gone.

## 1.21.0

### Added — per-network site host suffix

- `siteHostSuffixMainnet` (`spcapp.net`), `siteHostSuffixTestnet`
  (`spcapp.dev`) and `siteHostSuffixForChain(chainId)` — mirrors
  `SiteEngine.hostSuffixForChain` on the node (testnet chain id 2 →
  `spcapp.dev`, else `spcapp.net`).

## 1.20.0

### Added — storage delegate helpers (docs/delegated-contract-write-session.md §5.9)

- `storageDelegateScope` (`"storage"`), `storageDelegateCallMessage`,
  `storageDelegateArgsPut`, `storageDelegateArgsDelete`,
  `storageShardsDigestHex` — byte-for-byte parity with the node
  (`state_op_proof.storageDelegatePreimage` / `storageDelegateArgs*`) and the
  TypeScript SDK, so a delegate key can sign `storagePut`/`storageDelete`.

## 1.19.0

### Added — `StorageV2Client.pin` / `unpin`

- `pin(id)` → `({String id, bool pinned})` via `storagePin`; `unpin(id)` via
  `storageUnpin` — parity with the TypeScript SDK.

## 1.18.0

### Added — Storage v2

Parity with `sdk/ts/src/storage-v2` and the node's `storage*` v2 RPCs
(`docs/storage-v2-proposal.md`):

- `placementFor`, `shardId`, `objectId`, `defaultK` — weighted rendezvous
  (HRW) placement and shard/content ids, verified against the shared
  `zig/src/core/storage_v2_vectors.json` test vectors.
- `gfMul`, `gfInv`, `xpow`, `encodeShards`, `decodeShards`, `encodeObject`,
  `decodeObject` — Reed–Solomon over GF(256) (poly `0x11d`).
- `deriveObjectKey`, `encryptObject`, `decryptObject` — HKDF-SHA256 +
  AES-256-GCM client-key sealing (`version ‖ salt ‖ iv ‖ sealed ‖ tag`).
- `StorageV2Client` — `put`, `get`, `head`, `delete`, `quota`, `providers`
  over `storagePut`/`storageGet`/`storageStat`/`storageDelete`/
  `storageQuota`/`storageProviders`, with `StorageV2Error` typed codes.

## 1.17.0

### Changed
- `rpcBatch(requests)` hardened to match the TS SDK:
  - requests past the node's per-batch cap (100) are split across several
    `rpcBatch` calls and results still line up 1:1 with the input;
  - results are aligned by `id`, so a dropped slot yields a per-item error
    instead of shifting later results;
  - the handler's batch-level `{"accepted":false,"error":"…"}` answer becomes
    a per-item `{error}` for every request.

## 1.16.0

### Added
- `rpcBatch(requests)` — batch many RPC calls into one round-trip (named
  `rpcBatch` method; works through the Fractal `/api/rpc` edge). Each item is
  `{result}` or `{error}`; the batch throws only on transport failure.

## 1.15.0

### Changed
- **New wallets are BIP39 24 words (256-bit)** — `HdWallet.generate()` /
  `HdWallet.generateBip39()` now default to 32 bytes of entropy (24 words);
  pass `entropyBytes: 16` for 12 words. Every valid BIP39 length still imports.

### Added — delegated contract-write sessions

Parity with `sdk/ts/src/delegates.ts`:

- `contractDelegateCallMessage(chainId, owner, contract, method, args, ts, nonce)`
  — the `spc-contract-call-delegate-v1|…` preimage the delegate key signs.
- `encodeDelegateGrantOp(...)` — the `caller_delegate_grant` op bytes.
- `encodeDelegateRevokeOp(owner, grantId, pkHash: ...)` — revoke op bytes.
- `deriveGrantId(owner, delegatePubkey, contract, method)`.
- `delegatePubkeyHash(pk)` — BLAKE3-256 of the delegate public key.

## 1.14.0

### Added
- Fractal custom-domain verification + wallet-signed writes (parity with TS
  `site.ts`): `SiteClient.verifyDomain`, `SiteClient.dnsResolve`,
  `SiteClient.prepare` (`sitePrepare`), and the `domainTxtRecord` helper.

## 1.13.0

### Added
- **Fractal site hosting client** (`lib/src/site.dart`, exported from the
  library) — mirror of `sdk/ts/src/site.ts`:
  - `SiteClient` — `publish` / `renew` / `addDomain` / `removeDomain` / `retire` /
    `get` (by name, id or derived address) / `list` / `resolveHost`.
  - `buildManifest` / `uploadSite` / `uploadBlobs` — build the content-addressed
    manifest from a file map and upload to the blob gateway.
  - `Manifest`, `ManifestFile`, `SiteRecord`, `BuiltSite`, `SitePublishResult`,
    `UploadStats` types; `contentTypeFor`, `hashBytes`, `sitePathFor`, `siteHost`,
    `isValidSiteName` helpers.
  - Derived v3 `.sp` site address: `siteAddressFromPrincipal(ownerU64, name)`,
    `siteAddress(ownerAddress, name)`, `addressToPrincipal(address)`,
    `isV3SpAddress` — matches the node's `SiteEngine.deriveSiteAddress`
    (KAT: owner 7 / `myapp` →
    `8H3uhhVFTgqe3Bkzhk3ivYhCY7PL6eBgUXuZz4cdbh6e.sp`).

## 1.12.0

### Added
- **Feature parity with the TypeScript SDK** — ported remaining modules:
  - `token` (`TokenClient`, `TokenInfo`), `kv` (`KvStore`), `storage`
    (`StorageClient`), `ai` (`AiClient`), `contract` (`ContractClient`,
    `extractWasmExports`, `abiFromWasmExports`, `parseContractAbi`,
    `generateDartBindings`, `contractCodeHash`).
  - `types`: escrow / multisig / confidential-pool types, `NodeEvent`, `Block`,
    `Transaction`, `BalanceResult`.
  - `client`: escrow/multisig/confidential wrappers, `getBalanceFull`, and
    WebSocket event + escrow-event subscriptions (`web_socket_channel`).
  - `app_state` + `app_grant`: `AppStateClient` (prepare/create/get/list/put/
    grant/revoke/freeze/unfreeze/retire, session statements, `submitWithRetry`),
    ML-KEM-768 app-grant sealing/opening and commitment.
  - `confidential_wallet`: Keccak-256 note hashing, sparse Merkle tree, transfer/
    shield/unshield witnesses, ML-KEM note envelopes, `ConfidentialWallet`
    leaf sync / note sync / publish / prove.
  - `legacy_migration` + `pq_migration`: v1→v2 and v2/v1→v3 planners, fee math,
    journals.
  - MPC suite: `mpc_types` (typed error vocabulary), `mpc_envelope` (binding
    preimages/KATs), `mpc_client` (coordinator transport, sessions), `mpc_backup`
    (mnemonic HKDF + AES-256-GCM share backups and kits), `wallet_frost`
    (`MpcSigner`, device backend seam, `sealClientShare`), `mpc_webauthn` (PRF
    and passcode key derivation; web PRF via `package:web`).
  - `wallet_transaction`: `signTransactionWithMpc`, `signContractCallWithMpc`,
    `signContractCallWithWallet`.
- Added dependencies `web_socket_channel` and `pointycastle` (Keccak-256).

## 1.11.0

### Added
- **TriWallet (dApp wallet connector)** — mirrors `sdk/ts/src/triwallet.ts`:
  - Protocol (transport-agnostic): `DappRequest`/`DappResponse`, `TxParams`,
    `TriWalletConnectResult`, `TriWalletSignResult`, `TriWalletSendResult`,
    `WalletRedirectResult`, `DappMethod`, `buildConnectUrl`,
    `buildRedirectUrl`, `normalizeConnectResult`, `normalizePqBinding`,
    `parseSignResult`, `parseSendResult`, `addressAliasMap`,
    `resolveConnectedAddress`, `parseRedirectResponse`.
  - `TriWalletConnector` over a caller-supplied `TriWalletTransport`
    (`connect`, `signMessage`, `sendTransaction`, `signTypedData`, `hasSbt`,
    `resolveSpName`, `createDid`, `getAccountKind`, `openMpcSession`).
  - Web transport (`dart:library.js_interop` only): popup (`window.open` +
    `postMessage` `SPC_RESPONSE`, timeout, popup-closed detection) and redirect
    flow (`redirectConnect`/`redirectSignMessage`/`redirectSendTransaction` +
    `consumeWalletRedirect`, `isStandalonePwa`, `shouldUseRedirectFlow`). On
    non-web platforms a stub is exported; supply your own transport (WebView /
    deep link).

## 1.10.1

- Initial Dart SDK release.
- HD wallet (`HdWallet`): legacy 16-word + 17-word checksummed mnemonics and
  BIP39 (12–24 words), SLIP-0010 derivation (m/44'/709'/0'/0'/i'), v1/v2/v3
  `.sp` addresses.
- Post-quantum signing: ML-DSA-65 key derivation from the Ed25519 HD key, hybrid
  (Ed25519‖ML-DSA-65) and PQ-only envelopes, v3 transfer/contract preimages.
- Typed JSON-RPC client (`SierpinskiClient`) with retry/fallback and bearer auth.
- KYC helpers (`resolveKyc`, `normalizeKycLevel`, `meetsKyc`).
- ML-KEM-768 secret wrapping (`wrapSecret`/`unwrapSecret`/`rewrapSecret`).
- Byte-for-byte compatible with the TypeScript SDK and the Zig node
  (cross-language known-answer tests in `test/`).

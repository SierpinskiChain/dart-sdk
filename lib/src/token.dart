/// SRC-20 token client — mirrors `sdk/ts/src/token.ts`.
library;

import 'client.dart';

/// Token metadata from the contract's KV state.
class TokenInfo {
  final String address;
  final String name;
  final String symbol;
  final int decimals;
  final String totalSupply;

  const TokenInfo({
    required this.address,
    required this.name,
    required this.symbol,
    required this.decimals,
    required this.totalSupply,
  });
}

/// SRC-20 Token Client — high-level API for fungible token contracts.
class TokenClient {
  final SierpinskiClient client;
  final String address;

  TokenClient(this.client, this.address);

  Future<String?> _query(String key) async {
    final r = await client.rpc<Object?>('queryContract', {
      'contract_address': address,
      'key': key,
    });
    final m = r is Map ? r : null;
    if (m == null || m['found'] != true) return null;
    return m['value']?.toString();
  }

  Future<int> _call(String fn, String args) async {
    final r = await client.rpc<Object?>('callContract', {
      'contract_address': address,
      'method': fn,
      'args': args,
    });
    final m = r is Map ? r : null;
    if (m == null) return 0;
    final v = m['result'];
    if (v is num) return v.toInt();
    if (v is String) return int.tryParse(v) ?? 0;
    final out = m['output'];
    if (out != null) return int.tryParse('$out') ?? 0;
    return 0;
  }

  /// Initialize the token contract (admin only, call once).
  Future<int> init(String rootAddress) => _call('init', rootAddress);

  /// Balance of [address] (reads the contract's `bal:{addr}` key).
  Future<BigInt> balanceOf(String address) async =>
      BigInt.tryParse(await _query('bal:$address') ?? '0') ?? BigInt.zero;

  /// Total supply (reads the contract's `total_supply` key).
  Future<BigInt> totalSupply() async =>
      BigInt.tryParse(await _query('total_supply') ?? '0') ?? BigInt.zero;

  Future<int> transfer(String to, Object amount) =>
      _call('transfer', '$to|$amount');
  Future<int> mint(String to, Object amount) => _call('mint', '$to|$amount');
  Future<int> burn(Object amount) => _call('burn', '$amount');
  Future<int> approve(String spender, Object amount) =>
      _call('approve', '$spender|$amount');
  Future<int> transferFrom(String from, String to, Object amount) =>
      _call('transferFrom', '$from|$to|$amount');
  Future<int> pause() => _call('pause', '');
  Future<int> unpause() => _call('unpause', '');
  Future<int> freeze(String address) => _call('freeze', address);
  Future<int> unfreeze(String address) => _call('unfreeze', address);

  /// Token info (name, symbol, decimals) from the contract's KV state.
  Future<TokenInfo> getInfo() async {
    final name = await _query('name');
    final symbol = await _query('symbol');
    final decimalsRaw = await _query('decimals');
    final supply = await _query('total_supply');
    final parsed = decimalsRaw != null ? int.tryParse(decimalsRaw) : null;
    return TokenInfo(
      address: address,
      name: name ?? 'SRC-20 Token',
      symbol: symbol ?? 'TOKEN',
      decimals: parsed ?? 6,
      totalSupply: supply ?? '0',
    );
  }
}

/// Create a [TokenClient] for a deployed SRC-20 token contract.
TokenClient tokenClient(SierpinskiClient client, String contractAddress) =>
    TokenClient(client, contractAddress);

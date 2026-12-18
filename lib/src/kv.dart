/// KVStore — simple key-value contract interaction — mirrors `sdk/ts/src/kv.ts`.
library;

import 'client.dart';

/// Simple key-value contract interaction (setKey/getKey/incrCounter).
class KvStore {
  final SierpinskiClient client;
  final String address;

  KvStore(this.client, this.address);

  /// Write a key-value pair to contract state. Returns 1 when accepted.
  Future<int> setKey(String key, String value) async {
    final r = await client.rpc<Object?>('callContract', {
      'contract_address': address,
      'key': key,
      'value': value,
    });
    final m = r is Map ? r : null;
    return m != null && m['accepted'] == true ? 1 : 0;
  }

  /// Read a key from contract state — returns null if not found.
  Future<String?> getKey(String key) async {
    final r = await client.rpc<Object?>('queryContract', {
      'contract_address': address,
      'key': key,
    });
    final m = r is Map ? r : null;
    if (m == null || m['found'] != true) return null;
    return m['value']?.toString();
  }

  /// Increment a counter in contract state.
  Future<int> incrCounter(String key, {int delta = 1}) async {
    final current = int.tryParse(await getKey(key) ?? '0') ?? 0;
    final next = current + delta;
    await setKey(key, '$next');
    return next;
  }
}

/// WASM contract client and bytecode helpers — mirrors `sdk/ts/src/contract*.ts`.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:blake3_dart/blake3_dart.dart';

import 'bytes.dart';
import 'client.dart';

const List<int> _wasmMagic = [0x00, 0x61, 0x73, 0x6d]; // "\0asm"

/// Bytecode accepted by `deployWasm`: raw bytes, or a string (base64 / `0x` hex /
/// `data:` URL).
typedef ContractWasmInput = Object; // Uint8List or String

/// Caller-auth fields the node verifies for a signed `callContract`.
class ContractCallAuth {
  final String callerPubkey;
  final String callerSignature;
  final int callerTsMs;
  final int callerNonce;
  final int? callerAlg;
  final int? callerSigVersion;

  const ContractCallAuth({
    required this.callerPubkey,
    required this.callerSignature,
    required this.callerTsMs,
    required this.callerNonce,
    this.callerAlg,
    this.callerSigVersion,
  });

  Map<String, Object?> toJson() => {
        'caller_pubkey': callerPubkey,
        'caller_signature': callerSignature,
        'caller_ts_ms': callerTsMs,
        'caller_nonce': callerNonce,
        if (callerAlg != null) 'caller_alg': callerAlg,
        if (callerSigVersion != null) 'caller_sig_version': callerSigVersion,
      };
}

/// Optional initial KV entry for a deploy.
class ContractInitEntry {
  final String key;
  final String value;
  const ContractInitEntry({required this.key, required this.value});
}

class WasmDeployParams {
  final String contract;
  final String? name;
  final ContractWasmInput wasm;
  final String? caller;
  final String? pubkey;
  final ContractCallAuth? auth;
  final ContractInitEntry? init;
  final String? symbol;
  final int? decimals;
  final Object? maxSupply; // int | String | BigInt
  final String? kind;

  /// Verify `getContract().bytecodeHash` after deploy. Default true.
  final bool verify;
  final Duration verifyTimeout;
  final Duration verifyInterval;

  const WasmDeployParams({
    required this.contract,
    required this.wasm,
    this.name,
    this.caller,
    this.pubkey,
    this.auth,
    this.init,
    this.symbol,
    this.decimals,
    this.maxSupply,
    this.kind,
    this.verify = true,
    this.verifyTimeout = const Duration(seconds: 15),
    this.verifyInterval = const Duration(milliseconds: 250),
  });
}

class WasmDeployResult {
  final bool accepted;
  final String? name;
  final String contractAddress;
  final String? txHash;
  final String? deployer;
  final int? keys;
  final String codeHash;

  const WasmDeployResult({
    required this.accepted,
    required this.contractAddress,
    required this.codeHash,
    this.name,
    this.txHash,
    this.deployer,
    this.keys,
  });
}

class ContractCallParams {
  final String contract;
  final String method;
  final String args;
  final String caller;
  final ContractCallAuth? auth;

  const ContractCallParams({
    required this.contract,
    required this.method,
    this.args = '',
    required this.caller,
    this.auth,
  });
}

class ContractCallResult {
  final bool accepted;
  final String contractAddress;
  final String method;
  final String? txHash;
  final String? result;
  final int? code;
  final String? error;

  const ContractCallResult({
    required this.accepted,
    required this.contractAddress,
    required this.method,
    this.txHash,
    this.result,
    this.code,
    this.error,
  });

  factory ContractCallResult.fromJson(Map<String, dynamic> m) =>
      ContractCallResult(
        accepted: m['accepted'] == true,
        contractAddress: '${m['contract_address'] ?? m['contract'] ?? ''}',
        method: '${m['method'] ?? ''}',
        txHash: m['tx_hash']?.toString(),
        result: m['result']?.toString(),
        code: m['code'] is num ? (m['code'] as num).toInt() : null,
        error: m['error']?.toString(),
      );
}

class ContractQueryParams {
  final String contract;
  final String key;
  const ContractQueryParams({required this.contract, required this.key});
}

class ContractQueryResult {
  final bool accepted;
  final String contractAddress;
  final String contract;
  final String key;
  final bool found;
  final String? value;

  const ContractQueryResult({
    required this.accepted,
    required this.contractAddress,
    required this.contract,
    required this.key,
    required this.found,
    this.value,
  });
}

class ContractInfo {
  final bool found;
  final String address;
  final String? name;
  final String? owner;
  final String? kind;
  final String? bytecodeHash;
  final int? createdAt;
  final String? txHash;
  final String? tokenId;

  const ContractInfo({
    required this.found,
    required this.address,
    this.name,
    this.owner,
    this.kind,
    this.bytecodeHash,
    this.createdAt,
    this.txHash,
    this.tokenId,
  });

  factory ContractInfo.fromJson(Map<String, dynamic> m) => ContractInfo(
        found: m['found'] == true,
        address: '${m['address'] ?? ''}',
        name: m['name']?.toString(),
        owner: m['owner']?.toString(),
        kind: m['kind']?.toString(),
        bytecodeHash: m['bytecode_hash']?.toString(),
        createdAt:
            m['created_at'] is num ? (m['created_at'] as num).toInt() : null,
        txHash: m['tx_hash']?.toString(),
        tokenId: m['token_id']?.toString(),
      );
}

class DeployParams {
  final String contract;
  final String? key;
  final String? value;
  const DeployParams({required this.contract, this.key, this.value});
}

class DeployResult {
  final bool accepted;
  final String contract;
  final String? contractAddress;
  final int keys;
  const DeployResult({
    required this.accepted,
    required this.contract,
    this.contractAddress,
    this.keys = 0,
  });
}

class CallParams {
  final String contract;
  final String key;
  final String value;
  const CallParams(
      {required this.contract, required this.key, required this.value});
}

class CallResult {
  final bool accepted;
  final String? contract;
  final String? contractAddress;
  final String? key;
  final String? method;
  final String? txHash;
  final String? result;
  final int? code;
  final String? error;

  const CallResult({
    required this.accepted,
    this.contract,
    this.contractAddress,
    this.key,
    this.method,
    this.txHash,
    this.result,
    this.code,
    this.error,
  });
}

class QueryParams {
  final String contract;
  final String key;
  const QueryParams({required this.contract, required this.key});
}

class QueryResult {
  final bool accepted;
  final String contract;
  final String? contractAddress;
  final String key;
  final bool found;
  final String? value;

  const QueryResult({
    required this.accepted,
    required this.contract,
    this.contractAddress,
    required this.key,
    required this.found,
    this.value,
  });
}

// ── WASM code helpers ───────────────────────────────────────────────────────

Uint8List _asBytes(ContractWasmInput value) {
  if (value is Uint8List) {
    return value;
  }
  if (value is List<int>) {
    return Uint8List.fromList(value);
  }
  if (value is String) {
    final trimmed = value.trim();
    if (trimmed.startsWith('data:')) {
      final comma = trimmed.indexOf(',');
      if (comma < 0) {
        throw const FormatException('invalid data URL for WASM bytecode');
      }
      return base64Decode(trimmed.substring(comma + 1));
    }
    if (trimmed.startsWith('0x')) {
      return fromHex(trimmed);
    }
    return base64Decode(trimmed);
  }
  throw ArgumentError('unsupported WASM input: ${value.runtimeType}');
}

/// Decode and validate a WASM binary. Throws if the `\0asm` magic is missing.
Uint8List toWasmBytes(ContractWasmInput input) {
  final bytes = _asBytes(input);
  if (bytes.length < _wasmMagic.length) {
    throw const FormatException(r'not a WASM binary: missing \0asm magic');
  }
  for (var i = 0; i < _wasmMagic.length; i++) {
    if (bytes[i] != _wasmMagic[i]) {
      throw const FormatException(r'not a WASM binary: missing \0asm magic');
    }
  }
  return bytes;
}

/// Base64-encode WASM bytecode for the `deployContract` RPC.
String wasmToBase64(ContractWasmInput input) =>
    base64Encode(toWasmBytes(input));

/// BLAKE3 hash of WASM bytecode, matching `getContract().bytecode_hash`.
String contractCodeHash(ContractWasmInput input) =>
    toHex(blake3(toWasmBytes(input)));

// ── ABI helpers ─────────────────────────────────────────────────────────────

const List<String> _queryPrefixes = ['query_', 'get_', 'read_', 'view_'];

class _Inferred {
  final String mode;
  final String? key;
  const _Inferred(this.mode, this.key);
}

_Inferred _inferMethod(String name) {
  final lower = name.toLowerCase();
  for (final prefix in _queryPrefixes) {
    if (lower.startsWith(prefix)) {
      final key = name.substring(prefix.length);
      return _Inferred('query', key.isEmpty ? name : key);
    }
  }
  return const _Inferred('call', null);
}

class AbiMethod {
  final String name;
  final String mode; // 'query' | 'call'
  final String? key;
  final String? args;
  final String? returns;
  final String? description;

  const AbiMethod({
    required this.name,
    required this.mode,
    this.key,
    this.args,
    this.returns,
    this.description,
  });

  factory AbiMethod.normalised(Object? value) {
    if (value is! Map) {
      throw const FormatException('contract ABI method must be an object');
    }
    final name = value['name'];
    if (name is! String || name.isEmpty) {
      throw const FormatException('contract ABI method is missing a name');
    }
    final inferred = _inferMethod(name);
    final modeRaw = value['mode'];
    final mode = modeRaw == 'query' || modeRaw == 'call'
        ? modeRaw as String
        : inferred.mode;
    final keyRaw = value['key'];
    String? key;
    if (keyRaw is String && keyRaw.isNotEmpty) {
      key = keyRaw;
    } else if (mode == 'query') {
      key = inferred.key ?? name;
    }
    return AbiMethod(
      name: name,
      mode: mode,
      key: key,
      args: value['args']?.toString(),
      returns: value['returns']?.toString(),
      description: value['description']?.toString(),
    );
  }

  Map<String, Object?> toJson() => {
        'name': name,
        'mode': mode,
        if (key != null) 'key': key,
        if (args != null) 'args': args,
        if (returns != null) 'returns': returns,
        if (description != null) 'description': description,
      };
}

class ContractAbi {
  final String? name;
  final String? version;
  final String? description;
  final String? codeHash;
  final List<AbiMethod> methods;

  const ContractAbi(
      {this.name,
      this.version,
      this.description,
      this.codeHash,
      required this.methods});
}

/// Parse a generated ABI JSON file or a pre-built ABI map.
ContractAbi parseContractAbi(Object input) {
  final Object? parsed = input is String ? jsonDecode(input) : input;
  if (parsed is! Map) {
    throw const FormatException('contract ABI must be an object');
  }
  final methodsRaw = parsed['methods'];
  if (methodsRaw is! List) {
    throw const FormatException('contract ABI is missing a methods array');
  }
  return ContractAbi(
    name: parsed['name']?.toString(),
    version: parsed['version']?.toString(),
    description: parsed['description']?.toString(),
    codeHash: parsed['codeHash']?.toString(),
    methods: [for (final m in methodsRaw) AbiMethod.normalised(m)],
  );
}

class BindingGenerationOptions {
  final String contract;
  final String clientVarName;
  const BindingGenerationOptions(
      {required this.contract, this.clientVarName = 'client'});
}

String _propertyName(String name) =>
    RegExp(r'^[A-Za-z_$][A-Za-z0-9_$]*$').hasMatch(name)
        ? name
        : jsonEncode(name);

/// Generate a typed Dart binding module from an ABI.
String generateDartBindings(ContractAbi abi, BindingGenerationOptions options) {
  final clientVar = options.clientVarName;
  final contract = jsonEncode(options.contract);
  final safeName = options.contract.replaceAll(RegExp(r'[^A-Za-z0-9_$]'), '_');
  final bindingName =
      '${safeName.isEmpty ? 'Contract' : safeName[0].toUpperCase()}${safeName.length > 1 ? safeName.substring(1) : ''}Bindings';
  final hasCalls = abi.methods.any((m) => m.mode == 'call');
  final lines = <String>[];
  lines.add('// Auto-generated by sierpinskichain_sdk contract');
  lines.add(hasCalls
      ? "import 'package:sierpinskichain_sdk/sierpinskichain_sdk.dart';"
      : "import 'package:sierpinskichain_sdk/sierpinskichain_sdk.dart';");
  lines.add('');
  lines.add('Object create$bindingName(ContractClient $clientVar) {');
  lines.add('  return _$bindingName(\$clientVar);');
  lines.add('}');
  lines.add('');
  lines.add('class _$bindingName {');
  lines.add('  final ContractClient $clientVar;');
  lines.add('  _$bindingName(this.\$clientVar);');
  for (final method in abi.methods) {
    final property = _propertyName(method.name);
    if (method.mode == 'query') {
      lines.add('  Future<ContractQueryResult> $property() => $clientVar'
          '.queryKey(ContractQueryParams(contract: $contract, key: ${jsonEncode(method.key ?? method.name)}));');
    } else {
      lines.add(
          '  Future<ContractCallResult> $property({String caller = \'\', ContractCallAuth? auth}) => '
          '$clientVar.callMethod(ContractCallParams(contract: $contract, method: ${jsonEncode(method.name)}, caller: caller, auth: auth));');
    }
  }
  lines.add('}');
  return lines.join('\n');
}

// ── ContractClient ──────────────────────────────────────────────────────────

/// High-level WASM contract client (deploy/call/query/getContract).
class ContractClient {
  final SierpinskiClient _sdk;
  final String wsUrl;
  final String contractEventTopic;

  ContractClient(SierpinskiClientConfig config,
      {String? wsUrl, String? contractEventTopic})
      : _sdk = SierpinskiClient(config),
        wsUrl = wsUrl ??
            '${config.nodeUrl.replaceFirst(RegExp(r'^http'), 'ws').replaceFirst(RegExp(r'/rpc/?$'), '')}/ws',
        contractEventTopic = contractEventTopic ?? 'contract_events';

  /// The underlying RPC client.
  SierpinskiClient get client => _sdk;

  /// Deploy WASM bytecode.
  Future<WasmDeployResult> deployWasm(WasmDeployParams params) async {
    final codeHash = contractCodeHash(params.wasm);
    final body = <String, Object?>{
      'contract': params.contract,
      'name': params.name ?? params.contract,
      'wasm': wasmToBase64(params.wasm),
      if (params.caller != null) 'caller': params.caller,
      if (params.pubkey != null) 'pubkey': params.pubkey,
      if (params.symbol != null) 'symbol': params.symbol,
      if (params.decimals != null) 'decimals': params.decimals,
      if (params.maxSupply != null) 'max_supply': params.maxSupply.toString(),
      if (params.kind != null) 'kind': params.kind,
      if (params.init != null) 'key': params.init!.key,
      if (params.init != null) 'value': params.init!.value,
      if (params.auth != null) ...params.auth!.toJson(),
    };

    final deployedRaw = await _sdk.rpc<Object?>('deployContract', body);
    final deployed = deployedRaw is Map
        ? Map<String, dynamic>.from(deployedRaw)
        : <String, dynamic>{};
    final accepted = deployed['accepted'] == true;
    final contractAddress =
        '${deployed['contract_address'] ?? deployed['contract'] ?? ''}';
    if (!accepted || contractAddress.isEmpty) {
      throw StateError('deployContract did not return a contract address');
    }
    if (params.verify) {
      await waitForCode(
        contractAddress,
        codeHash,
        timeout: params.verifyTimeout,
        interval: params.verifyInterval,
      );
    }
    return WasmDeployResult(
      accepted: accepted,
      name: deployed['name']?.toString(),
      contractAddress: contractAddress,
      txHash: deployed['tx_hash']?.toString(),
      deployer: deployed['deployer']?.toString(),
      keys: deployed['keys'] is num ? (deployed['keys'] as num).toInt() : null,
      codeHash: codeHash,
    );
  }

  /// Poll `getContract` until the node reports the expected bytecode hash.
  Future<ContractInfo> waitForCode(
    String contract,
    String expectedHash, {
    Duration timeout = const Duration(seconds: 15),
    Duration interval = const Duration(milliseconds: 250),
  }) async {
    final deadline = DateTime.now().add(timeout);
    late ContractInfo last;
    for (;;) {
      last = await getContract(contract);
      if (last.found && last.bytecodeHash == expectedHash) {
        return last;
      }
      if (DateTime.now().add(interval).isAfter(deadline)) {
        break;
      }
      await Future<void>.delayed(interval);
    }
    final saw = last.bytecodeHash != null
        ? ' (node reported ${last.bytecodeHash})'
        : '';
    throw StateError(
        'contract $contract did not store bytecode $expectedHash$saw');
  }

  /// Execute a deployed WASM export.
  Future<ContractCallResult> callMethod(ContractCallParams params) async {
    final body = <String, Object?>{
      'contract_address': params.contract,
      'method': params.method,
      'args': params.args,
      'caller': params.caller,
      if (params.auth != null) ...params.auth!.toJson(),
    };
    final raw = await _sdk.rpc<Object?>('callContract', body);
    final m = raw is Map ? Map<String, dynamic>.from(raw) : <String, dynamic>{};
    return ContractCallResult.fromJson(m);
  }

  /// Read a contract KV key without executing bytecode.
  Future<ContractQueryResult> queryKey(ContractQueryParams params) async {
    final raw = await _sdk.rpc<Object?>('queryContract', {
      'contract_address': params.contract,
      'key': params.key,
    });
    final m = raw is Map ? Map<String, dynamic>.from(raw) : <String, dynamic>{};
    final address =
        '${m['contract_address'] ?? m['contract'] ?? params.contract}';
    return ContractQueryResult(
      accepted: m['accepted'] == true,
      contractAddress: address,
      contract: address,
      key: '${m['key'] ?? params.key}',
      found: m['found'] == true,
      value: m['value']?.toString(),
    );
  }

  /// Contract metadata, including the deployed bytecode hash.
  Future<ContractInfo> getContract(String contract) async {
    final raw = await _sdk.rpc<Object?>('getContract', {'address': contract});
    final m = raw is Map ? Map<String, dynamic>.from(raw) : <String, dynamic>{};
    return ContractInfo.fromJson(m);
  }

  // ── Legacy KV-only methods ────────────────────────────────────────────────

  Future<DeployResult> deploy(DeployParams params) async {
    final raw = await _sdk.rpc<Object?>('deployContract', {
      'contract': params.contract,
      if (params.key != null) 'key': params.key,
      if (params.value != null) 'value': params.value,
    });
    final m = raw is Map ? Map<String, dynamic>.from(raw) : <String, dynamic>{};
    final address = '${m['contract_address'] ?? m['contract'] ?? ''}';
    return DeployResult(
      accepted: m['accepted'] == true,
      contract: address,
      contractAddress: address,
      keys: m['keys'] is num ? (m['keys'] as num).toInt() : 0,
    );
  }

  Future<CallResult> call(CallParams params) async {
    final raw = await _sdk.rpc<Object?>('callContract', {
      'contract_address': params.contract,
      'key': params.key,
      'value': params.value,
    });
    final m = raw is Map ? Map<String, dynamic>.from(raw) : <String, dynamic>{};
    final address = (m['contract_address'] ?? m['contract'])?.toString();
    return CallResult(
      accepted: m['accepted'] == true,
      contract: address,
      contractAddress: address,
      key: m['key']?.toString(),
      method: m['method']?.toString(),
      txHash: m['tx_hash']?.toString(),
      result: m['result']?.toString(),
      code: m['code'] is num ? (m['code'] as num).toInt() : null,
      error: m['error']?.toString(),
    );
  }

  Future<QueryResult> query(QueryParams params) async {
    final raw = await _sdk.rpc<Object?>('queryContract', {
      'contract_address': params.contract,
      'key': params.key,
    });
    final m = raw is Map ? Map<String, dynamic>.from(raw) : <String, dynamic>{};
    final address =
        '${m['contract_address'] ?? m['contract'] ?? params.contract}';
    return QueryResult(
      accepted: m['accepted'] == true,
      contract: address,
      contractAddress: address,
      key: '${m['key'] ?? params.key}',
      found: m['found'] == true,
      value: m['value']?.toString(),
    );
  }

  void disconnect() {}
}

// ── WASM export extraction (pure Dart; no WebAssembly API on the VM) ────────

class WasmExportEntry {
  final String name;
  final String kind; // 'function' | 'memory' | 'table' | 'global'
  const WasmExportEntry({required this.name, required this.kind});
}

int _readLebU32(List<int> b, List<int> cursor) {
  var result = 0;
  var shift = 0;
  while (true) {
    final byte = b[cursor[0]++];
    result |= (byte & 0x7f) << shift;
    if ((byte & 0x80) == 0) break;
    shift += 7;
  }
  return result;
}

String _readName(List<int> b, List<int> cursor) {
  final len = _readLebU32(b, cursor);
  final start = cursor[0];
  cursor[0] = start + len;
  return utf8.decode(b.sublist(start, start + len), allowMalformed: true);
}

const List<String> _wasmExportKinds = ['function', 'table', 'memory', 'global'];

/// Parse the WASM export section and return every exported entry.
List<WasmExportEntry> extractWasmExports(Uint8List bytes) {
  if (bytes.length < 8 ||
      bytes[0] != 0x00 ||
      bytes[1] != 0x61 ||
      bytes[2] != 0x73 ||
      bytes[3] != 0x6d) {
    throw const FormatException('not a WebAssembly module');
  }
  var pos = 8;
  final out = <WasmExportEntry>[];
  while (pos < bytes.length) {
    final sectionId = bytes[pos++];
    final cursor = [pos];
    final len = _readLebU32(bytes, cursor);
    final sectionStart = cursor[0];
    final sectionEnd = sectionStart + len;
    if (sectionId == 7) {
      final c = [sectionStart];
      final count = _readLebU32(bytes, c);
      for (var i = 0; i < count; i++) {
        final name = _readName(bytes, c);
        final kindIdx = bytes[c[0]++];
        _readLebU32(bytes, c); // index
        final kind = kindIdx < _wasmExportKinds.length
            ? _wasmExportKinds[kindIdx]
            : 'unknown';
        out.add(WasmExportEntry(name: name, kind: kind));
      }
      return out;
    }
    pos = sectionEnd;
  }
  return out;
}

/// Infer an ABI from the exported functions of a WASM module.
ContractAbi abiFromWasmExports(List<int> bytes) {
  final methods = <AbiMethod>[
    for (final entry in extractWasmExports(
        bytes is Uint8List ? bytes : Uint8List.fromList(bytes)))
      if (entry.kind == 'function')
        AbiMethod(
          name: entry.name,
          mode: _inferMethod(entry.name).mode,
          key: _inferMethod(entry.name).key,
        ),
  ];
  return ContractAbi(methods: methods);
}

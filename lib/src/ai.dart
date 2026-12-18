/// AI client — mirrors `sdk/ts/src/ai-client.ts` and `ai-types.ts`.
library;

import 'client.dart';

BigInt _toBigInt(Object? value) {
  if (value is BigInt) {
    return value;
  }
  if (value is int) {
    return BigInt.from(value);
  }
  if (value is num) {
    return BigInt.from(value.truncate());
  }
  if (value is String && value.isNotEmpty) {
    return BigInt.tryParse(value) ?? BigInt.zero;
  }
  return BigInt.zero;
}

int _toNumber(Object? value, [int fallback = 0]) {
  if (value is num) {
    return value.toInt();
  }
  if (value is String && value.isNotEmpty) {
    return int.tryParse(value) ?? fallback;
  }
  return fallback;
}

Map<String, dynamic> _map(Object? raw) =>
    raw is Map ? Map<String, dynamic>.from(raw) : <String, dynamic>{};

class FraudScoreResult {
  final String address;
  final BigInt fraudScore;
  final BigInt threshold;
  final String verdict;
  const FraudScoreResult({
    required this.address,
    required this.fraudScore,
    required this.threshold,
    required this.verdict,
  });
}

class TrustEconomyResult {
  final String address;
  final BigInt nodeId;
  final BigInt trustMp;
  final String tier;
  final int feeDiscountBp;
  final int collateralBp;
  final BigInt governanceWeight;
  const TrustEconomyResult({
    required this.address,
    required this.nodeId,
    required this.trustMp,
    required this.tier,
    required this.feeDiscountBp,
    required this.collateralBp,
    required this.governanceWeight,
  });
}

class McpStatusResult {
  final String status;
  final String? model;
  final int? sessions;
  final Map<String, dynamic> raw;
  const McpStatusResult(
      {required this.status, this.model, this.sessions, required this.raw});
}

class McpRestartResult {
  final bool accepted;
  final String? message;
  final Map<String, dynamic> raw;
  const McpRestartResult(
      {required this.accepted, this.message, required this.raw});
}

class AiModel {
  final String id;
  final bool? loaded;
  final BigInt? sizeBytes;
  final int? context;
  const AiModel({required this.id, this.loaded, this.sizeBytes, this.context});
}

class AiModelListResult {
  final List<AiModel> models;
  const AiModelListResult(this.models);
}

class LoadModelParams {
  final String model;
  const LoadModelParams(this.model);
}

class LoadModelResult {
  final bool accepted;
  final String model;
  final Map<String, dynamic> raw;
  const LoadModelResult(
      {required this.accepted, required this.model, required this.raw});
}

class UnloadModelParams {
  final String model;
  const UnloadModelParams(this.model);
}

class UnloadModelResult {
  final bool accepted;
  final String model;
  final Map<String, dynamic> raw;
  const UnloadModelResult(
      {required this.accepted, required this.model, required this.raw});
}

class InferParams {
  final String model;
  final String prompt;
  final double? temperature;
  final int? maxTokens;
  final bool? stream;
  const InferParams({
    required this.model,
    required this.prompt,
    this.temperature,
    this.maxTokens,
    this.stream,
  });
}

class InferResult {
  final bool accepted;
  final String model;
  final String output;
  final BigInt? tokens;
  final Map<String, dynamic> raw;
  const InferResult({
    required this.accepted,
    required this.model,
    required this.output,
    this.tokens,
    required this.raw,
  });
}

class AiClient {
  final SierpinskiClient _sdk;
  AiClient(SierpinskiClientConfig config) : _sdk = SierpinskiClient(config);
  AiClient.fromClient(SierpinskiClient client) : _sdk = client;

  SierpinskiClient get client => _sdk;

  Future<FraudScoreResult> getFraudScore(String address) async {
    final raw =
        _map(await _sdk.rpc<Object?>('getFraudScore', {'address': address}));
    return FraudScoreResult(
      address: '${raw['address'] ?? address}',
      fraudScore: _toBigInt(raw['fraud_score']),
      threshold: _toBigInt(raw['threshold']),
      verdict: '${raw['verdict'] ?? 'clean'}',
    );
  }

  Future<TrustEconomyResult> getTrustEconomy(String address) async {
    final raw =
        _map(await _sdk.rpc<Object?>('getTrustEconomy', {'address': address}));
    return TrustEconomyResult(
      address: '${raw['address'] ?? address}',
      nodeId: _toBigInt(raw['node_id']),
      trustMp: _toBigInt(raw['trust_mp']),
      tier: '${raw['tier'] ?? 'unknown'}',
      feeDiscountBp: _toNumber(raw['fee_discount_bp']),
      collateralBp: _toNumber(raw['collateral_bp']),
      governanceWeight: _toBigInt(raw['governance_weight']),
    );
  }

  Future<McpStatusResult> mcpStatus() async {
    final raw = _map(await _sdk.rpc<Object?>('mcpStatus'));
    return McpStatusResult(
      status: '${raw['status'] ?? 'unknown'}',
      model: raw['model']?.toString(),
      sessions: raw['sessions'] != null ? _toNumber(raw['sessions']) : null,
      raw: raw,
    );
  }

  Future<McpRestartResult> mcpRestart() async {
    final raw = _map(await _sdk.rpc<Object?>('mcpRestart'));
    return McpRestartResult(
      accepted: raw['accepted'] == true,
      message: raw['message']?.toString(),
      raw: raw,
    );
  }

  Future<AiModelListResult> listModels() async {
    final raw = _map(await _sdk.rpc<Object?>('listModels'));
    final modelsRaw = raw['models'] is List ? raw['models'] as List : const [];
    final models = <AiModel>[];
    for (final entry in modelsRaw) {
      if (entry is! Map) {
        continue;
      }
      final id = entry['id'] is String
          ? entry['id'] as String
          : (entry['name'] is String ? entry['name'] as String : '');
      if (id.isEmpty) {
        continue;
      }
      models.add(AiModel(
        id: id,
        loaded: entry['loaded'] is bool ? entry['loaded'] as bool : null,
        sizeBytes:
            entry['size_bytes'] != null ? _toBigInt(entry['size_bytes']) : null,
        context: entry['context'] != null ? _toNumber(entry['context']) : null,
      ));
    }
    return AiModelListResult(models);
  }

  Future<LoadModelResult> loadModel(LoadModelParams params) async {
    final raw =
        _map(await _sdk.rpc<Object?>('loadModel', {'model': params.model}));
    return LoadModelResult(
      accepted: raw['accepted'] == true,
      model: '${raw['model'] ?? params.model}',
      raw: raw,
    );
  }

  Future<UnloadModelResult> unloadModel(UnloadModelParams params) async {
    final raw =
        _map(await _sdk.rpc<Object?>('unloadModel', {'model': params.model}));
    return UnloadModelResult(
      accepted: raw['accepted'] == true,
      model: '${raw['model'] ?? params.model}',
      raw: raw,
    );
  }

  Future<InferResult> infer(InferParams params) async {
    final raw = _map(await _sdk.rpc<Object?>('aiInfer', {
      'model': params.model,
      'prompt': params.prompt,
      if (params.temperature != null) 'temperature': params.temperature,
      if (params.maxTokens != null) 'max_tokens': params.maxTokens,
      if (params.stream != null) 'stream': params.stream,
    }));
    return InferResult(
      accepted: raw['accepted'] is bool ? raw['accepted'] as bool : true,
      model: '${raw['model'] ?? params.model}',
      output: '${raw['output'] ?? raw['text'] ?? ''}',
      tokens: raw['tokens'] != null ? _toBigInt(raw['tokens']) : null,
      raw: raw,
    );
  }
}

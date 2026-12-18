/// Storage client — mirrors `sdk/ts/src/storage-client.ts` and `storage-types.ts`.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'client.dart';

class StorageClientConfig {
  final SierpinskiClientConfig client;
  final int defaultReplication;
  final int defaultDurationEpochs;

  const StorageClientConfig(this.client,
      {this.defaultReplication = 3, this.defaultDurationEpochs = 1});
}

class GetStorageInfoParams {
  final Object? providerId; // BigInt | int
  const GetStorageInfoParams({this.providerId});
}

class StorageProviderInfo {
  final BigInt providerId;
  final int status;
  final BigInt stake;
  final BigInt capacityBytes;
  final BigInt usedBytes;
  final BigInt totalRewards;
  final BigInt totalSlashed;
  final BigInt uptimeEpochs;
  final BigInt totalEpochs;
  final BigInt challengesPassed;
  final BigInt challengesTotal;
  final BigInt slashCount;
  final BigInt currentEpoch;

  const StorageProviderInfo({
    required this.providerId,
    required this.status,
    required this.stake,
    required this.capacityBytes,
    required this.usedBytes,
    required this.totalRewards,
    required this.totalSlashed,
    required this.uptimeEpochs,
    required this.totalEpochs,
    required this.challengesPassed,
    required this.challengesTotal,
    required this.slashCount,
    required this.currentEpoch,
  });
}

class RespondStorageChallengeParams {
  final Object challengeId; // BigInt | int
  final bool passed;
  const RespondStorageChallengeParams(
      {required this.challengeId, required this.passed});
}

class RespondStorageChallengeResult {
  final bool accepted;
  final BigInt challengeId;
  final bool passed;
  const RespondStorageChallengeResult({
    required this.accepted,
    required this.challengeId,
    required this.passed,
  });
}

class StorageStats {
  final BigInt activeProviders;
  final BigInt totalCapacityBytes;
  final BigInt totalUsedBytes;
  final BigInt pendingChallenges;
  final BigInt totalRewardsPaid;
  final BigInt currentEpoch;

  const StorageStats({
    required this.activeProviders,
    required this.totalCapacityBytes,
    required this.totalUsedBytes,
    required this.pendingChallenges,
    required this.totalRewardsPaid,
    required this.currentEpoch,
  });
}

class UploadFileParams {
  final Object data; // Uint8List | String
  final Object? owner; // String | BigInt
  final int? replication;
  final int? durationEpochs;
  final Map<String, String>? metadata;

  const UploadFileParams({
    required this.data,
    this.owner,
    this.replication,
    this.durationEpochs,
    this.metadata,
  });
}

class UploadFileResult {
  final bool accepted;
  final String fileId;
  final BigInt bytes;
  final int replication;
  final BigInt? costUspc;

  const UploadFileResult({
    required this.accepted,
    required this.fileId,
    required this.bytes,
    required this.replication,
    this.costUspc,
  });
}

class DownloadFileParams {
  final String fileId;
  const DownloadFileParams({required this.fileId});
}

class DownloadFileResult {
  final bool accepted;
  final String fileId;
  final Uint8List bytes;
  final BigInt sizeBytes;
  const DownloadFileResult({
    required this.accepted,
    required this.fileId,
    required this.bytes,
    required this.sizeBytes,
  });
}

class PinFileParams {
  final String fileId;
  final Object? owner;
  const PinFileParams({required this.fileId, this.owner});
}

class PinFileResult {
  final bool accepted;
  final String fileId;
  final bool pinned;
  const PinFileResult(
      {required this.accepted, required this.fileId, required this.pinned});
}

class RetrievalProofParams {
  final String fileId;
  final Object? chunkIndex;
  const RetrievalProofParams({required this.fileId, this.chunkIndex});
}

class RetrievalProofResult {
  final bool accepted;
  final String fileId;
  final String proof;
  final String? root;
  const RetrievalProofResult({
    required this.accepted,
    required this.fileId,
    required this.proof,
    this.root,
  });
}

class EstimateStorageCostParams {
  final Object bytes; // BigInt | int
  final int? replication;
  final int? durationEpochs;
  const EstimateStorageCostParams(
      {required this.bytes, this.replication, this.durationEpochs});
}

class EstimateStorageCostResult {
  final BigInt bytes;
  final int replication;
  final int durationEpochs;
  final BigInt totalCostUspc;
  const EstimateStorageCostResult({
    required this.bytes,
    required this.replication,
    required this.durationEpochs,
    required this.totalCostUspc,
  });
}

// ── Helpers ─────────────────────────────────────────────────────────────────

String _toWireInteger(Object value, String field) {
  if (value is BigInt) {
    if (value.isNegative) {
      throw ArgumentError('$field must be a non-negative integer');
    }
    return value.toString();
  }
  if (value is int) {
    if (value < 0) {
      throw ArgumentError('$field must be a non-negative integer');
    }
    return '$value';
  }
  throw ArgumentError('$field must be a non-negative integer');
}

String _toWireActor(Object value) =>
    value is BigInt ? value.toString() : '$value';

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

Uint8List _normalizeBytes(Object data) {
  if (data is String) {
    return Uint8List.fromList(utf8.encode(data));
  }
  if (data is Uint8List) {
    return data;
  }
  if (data is List<int>) {
    return Uint8List.fromList(data);
  }
  throw ArgumentError('data must be Uint8List or String');
}

Map<String, dynamic> _map(Object? raw) =>
    raw is Map ? Map<String, dynamic>.from(raw) : <String, dynamic>{};

/// Storage client — file upload/download, pinning, provider info and stats.
class StorageClient {
  final SierpinskiClient _sdk;
  final int _defaultReplication;
  final int _defaultDurationEpochs;

  StorageClient(StorageClientConfig config)
      : _sdk = SierpinskiClient(config.client),
        _defaultReplication = config.defaultReplication,
        _defaultDurationEpochs = config.defaultDurationEpochs;

  SierpinskiClient get client => _sdk;

  Future<StorageProviderInfo> getStorageInfo(
      [GetStorageInfoParams? params]) async {
    final raw = _map(await _sdk.rpc<Object?>('getStorageInfo', {
      if (params?.providerId != null)
        'provider_id': _toWireInteger(params!.providerId!, 'providerId'),
    }));
    return StorageProviderInfo(
      providerId: _toBigInt(raw['provider_id']),
      status: _toNumber(raw['status']),
      stake: _toBigInt(raw['stake']),
      capacityBytes: _toBigInt(raw['capacity_bytes']),
      usedBytes: _toBigInt(raw['used_bytes']),
      totalRewards: _toBigInt(raw['total_rewards']),
      totalSlashed: _toBigInt(raw['total_slashed']),
      uptimeEpochs: _toBigInt(raw['uptime_epochs']),
      totalEpochs: _toBigInt(raw['total_epochs']),
      challengesPassed: _toBigInt(raw['challenges_passed']),
      challengesTotal: _toBigInt(raw['challenges_total']),
      slashCount: _toBigInt(raw['slash_count']),
      currentEpoch: _toBigInt(raw['current_epoch']),
    );
  }

  Future<RespondStorageChallengeResult> respondStorageChallenge(
      RespondStorageChallengeParams params) async {
    final raw = _map(await _sdk.rpc<Object?>('respondStorageChallenge', {
      'challenge_id': _toWireInteger(params.challengeId, 'challengeId'),
      'passed': params.passed,
    }));
    return RespondStorageChallengeResult(
      accepted: raw['accepted'] == true,
      challengeId: _toBigInt(raw['challenge_id']),
      passed: raw['passed'] == true,
    );
  }

  Future<StorageStats> getStorageStats() async {
    final raw = _map(await _sdk.rpc<Object?>('getStorageStats'));
    return StorageStats(
      activeProviders: _toBigInt(raw['active_providers']),
      totalCapacityBytes: _toBigInt(raw['total_capacity_bytes']),
      totalUsedBytes: _toBigInt(raw['total_used_bytes']),
      pendingChallenges: _toBigInt(raw['pending_challenges']),
      totalRewardsPaid: _toBigInt(raw['total_rewards_paid']),
      currentEpoch: _toBigInt(raw['current_epoch']),
    );
  }

  Future<UploadFileResult> uploadFile(UploadFileParams params) async {
    final bytes = _normalizeBytes(params.data);
    final raw = _map(await _sdk.rpc<Object?>('storeFile', {
      'payload_base64': base64Encode(bytes),
      if (params.owner != null) 'owner': _toWireActor(params.owner!),
      'replication': params.replication ?? _defaultReplication,
      'duration_epochs': params.durationEpochs ?? _defaultDurationEpochs,
      if (params.metadata != null) 'metadata': params.metadata,
    }));
    return UploadFileResult(
      accepted: raw['accepted'] == true,
      fileId: '${raw['file_id'] ?? ''}',
      bytes: _toBigInt(raw['bytes']),
      replication: _toNumber(raw['replication'], _defaultReplication),
      costUspc: raw['cost_uspc'] != null ? _toBigInt(raw['cost_uspc']) : null,
    );
  }

  Future<DownloadFileResult> downloadFile(DownloadFileParams params) async {
    final raw = _map(
        await _sdk.rpc<Object?>('retrieveFile', {'file_id': params.fileId}));
    final b64 = '${raw['payload_base64'] ?? ''}';
    return DownloadFileResult(
      accepted: raw['accepted'] == true,
      fileId: '${raw['file_id'] ?? params.fileId}',
      bytes: b64.isEmpty ? Uint8List(0) : base64Decode(b64),
      sizeBytes: _toBigInt(raw['size_bytes']),
    );
  }

  Future<PinFileResult> pinFile(PinFileParams params) =>
      _pin('pinFile', params);
  Future<PinFileResult> unpinFile(PinFileParams params) =>
      _pin('unpinFile', params);

  Future<PinFileResult> _pin(String method, PinFileParams params) async {
    final raw = _map(await _sdk.rpc<Object?>(method, {
      'file_id': params.fileId,
      if (params.owner != null) 'owner': _toWireActor(params.owner!),
    }));
    return PinFileResult(
      accepted: raw['accepted'] == true,
      fileId: '${raw['file_id'] ?? params.fileId}',
      pinned: raw['pinned'] == true,
    );
  }

  Future<RetrievalProofResult> getRetrievalProof(
      RetrievalProofParams params) async {
    final raw = _map(await _sdk.rpc<Object?>('getRetrievalProof', {
      'file_id': params.fileId,
      if (params.chunkIndex != null)
        'chunk_index': _toWireInteger(params.chunkIndex!, 'chunkIndex'),
    }));
    return RetrievalProofResult(
      accepted: raw['accepted'] == true,
      fileId: '${raw['file_id'] ?? params.fileId}',
      proof: '${raw['proof'] ?? ''}',
      root: raw['root']?.toString(),
    );
  }

  Future<EstimateStorageCostResult> estimateStorageCost(
      EstimateStorageCostParams params) async {
    final replication = params.replication ?? _defaultReplication;
    final duration = params.durationEpochs ?? _defaultDurationEpochs;
    final raw = _map(await _sdk.rpc<Object?>('estimateStorageCost', {
      'bytes': _toWireInteger(params.bytes, 'bytes'),
      'replication': replication,
      'duration_epochs': duration,
    }));
    return EstimateStorageCostResult(
      bytes: _toBigInt(raw['bytes'] ?? params.bytes),
      replication: _toNumber(raw['replication'], replication),
      durationEpochs: _toNumber(raw['duration_epochs'], duration),
      totalCostUspc: _toBigInt(raw['total_cost_uspc']),
    );
  }
}

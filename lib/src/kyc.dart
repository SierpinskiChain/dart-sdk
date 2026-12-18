/// KYC utilities — resolve compliance status for a Sierpinski address
/// (mirrors `sdk/ts/src/kyc.ts`).
library;

import 'client.dart';

/// On-chain KYC level (normalised to Title Case).
enum KycLevel { none, basic, standard, enhanced, institutional }

/// Compliance/KYC status for an address.
class KycInfo {
  final String address;
  final KycLevel kyc;
  final String jurisdiction;
  final bool frozen;
  final int dailyLimit;
  final int dailyUsed;
  const KycInfo({
    required this.address,
    required this.kyc,
    required this.jurisdiction,
    required this.frozen,
    required this.dailyLimit,
    required this.dailyUsed,
  });
}

const Map<String, KycLevel> _nodeLevelToKyc = {
  'none': KycLevel.none,
  'basic': KycLevel.basic,
  'standard': KycLevel.standard,
  'enhanced': KycLevel.enhanced,
  'institutional': KycLevel.institutional,
};

/// Normalise the node's lowercase level into a [KycLevel].
KycLevel normalizeKycLevel(Object? raw) {
  if (raw is! String) return KycLevel.none;
  return _nodeLevelToKyc[raw.trim().toLowerCase()] ?? KycLevel.none;
}

/// True when [level] is at least [required].
bool meetsKyc(KycLevel level, KycLevel required) =>
    level.index >= required.index;

/// Fetch on-chain compliance/KYC status for an address. Returns null when the
/// node has no record.
Future<KycInfo?> resolveKyc(SierpinskiClient client, String address) async {
  try {
    final raw =
        await client.rpc<Object?>('getCompliance', {'address': address});
    if (raw is! Map) return null;
    final m = Map<String, dynamic>.from(raw);
    return KycInfo(
      address: '${m['address'] ?? address}',
      kyc: normalizeKycLevel(m['kyc']),
      jurisdiction: '${m['jurisdiction'] ?? 'Unknown'}',
      frozen: m['frozen'] == true,
      dailyLimit:
          int.tryParse('${m['daily_limit'] ?? m['dailyLimit'] ?? 0}') ?? 0,
      dailyUsed: int.tryParse('${m['daily_used'] ?? m['dailyUsed'] ?? 0}') ?? 0,
    );
  } catch (_) {
    return null;
  }
}

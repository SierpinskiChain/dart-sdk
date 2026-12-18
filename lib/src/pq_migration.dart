/// v2 (or v1) → v3 account migration planner and journal.
///
/// Mirrors `sdk/ts/src/pq-migration.ts`. Only state a signed transaction can
/// move is planned; stake, contract roles and KYC SBTs are surfaced as
/// warnings.
library;

import 'legacy_migration.dart';

/// 44 Base58 chars + ".sp".
const int v3FullLen = 47;

/// Inputs for [planPqMigration].
class PqMigrationInput {
  /// Existing v1 (15) or v2 (25) address that holds the funds.
  final String source;

  /// New v3 (47) address derived from the same mnemonic.
  final String target;

  /// Spendable native balance in μSPC (decimal string).
  final String nativeAvailable;

  /// Native balance locked as stake in μSPC (reported, not moved).
  final String? nativeStaked;
  final List<TokenHolding> tokens;

  /// Fee in basis points; pass 0 on a zero-fee chain.
  final int? feeBp;

  const PqMigrationInput({
    required this.source,
    required this.target,
    required this.nativeAvailable,
    this.nativeStaked,
    this.tokens = const [],
    this.feeBp,
  });
}

/// Result of [planPqMigration].
class PqMigrationPlan {
  final String source;
  final String target;
  final int feeBp;
  final List<MigrationStep> steps;

  /// Reasons a move cannot be planned at all (never silently dropped).
  final List<String> blocked;

  /// State this tool cannot move; surfaced for the operator.
  final List<String> warnings;

  const PqMigrationPlan({
    required this.source,
    required this.target,
    required this.feeBp,
    required this.steps,
    required this.blocked,
    required this.warnings,
  });
}

bool _isRawInteger(String s) => RegExp(r'^[0-9]+$').hasMatch(s);

bool _isSourceAddress(String a) =>
    (a.length == v1AddressLen || a.length == v2FullLen) && a.endsWith('.sp');

bool _isV3Address(String a) => a.length == v3FullLen && a.endsWith('.sp');

/// Build an ordered PQ migration plan. Pure: no I/O, safe to snapshot.
PqMigrationPlan planPqMigration(PqMigrationInput input) {
  final feeBp = input.feeBp ?? defaultFeeBp;
  final steps = <MigrationStep>[];
  final blocked = <String>[];
  final warnings = <String>[];

  if (!_isSourceAddress(input.source)) {
    blocked.add(
        'source ${input.source.isEmpty ? '<empty>' : input.source} is not a v1/v2 address ($v1AddressLen or $v2FullLen chars + .sp)');
  }
  if (!_isV3Address(input.target)) {
    blocked.add(
        'target ${input.target.isEmpty ? '<empty>' : input.target} is not a v3 address ($v3FullLen chars + .sp)');
  }
  if (blocked.isNotEmpty) {
    return PqMigrationPlan(
        source: input.source,
        target: input.target,
        feeBp: feeBp,
        steps: steps,
        blocked: blocked,
        warnings: warnings);
  }
  if (input.source == input.target) {
    blocked.add('source and target are the same address');
  }

  if (!_isRawInteger(input.nativeAvailable)) {
    blocked.add(
        'nativeAvailable is not an integer amount: ${input.nativeAvailable}');
  } else {
    final available = BigInt.parse(input.nativeAvailable);
    final amount = amountAfterFee(available, feeBp);
    if (available <= BigInt.zero) {
      warnings.add('no spendable native balance');
    } else if (amount <= BigInt.zero) {
      blocked
          .add('available balance $available is smaller than the transfer fee');
    } else {
      steps.add(MigrationStep(
        kind: StepKind.native,
        label: 'native SPC $amountμ (fee ${transferFee(amount, feeBp)}μ)',
        amount: amount.toString(),
      ));
    }
  }

  final staked = input.nativeStaked ?? '0';
  if (_isRawInteger(staked) && BigInt.parse(staked) > BigInt.zero) {
    warnings.add(
        '$stakedμ is locked as stake; unstake first, then re-stake from the v3 address');
  }

  for (final t in input.tokens) {
    if (!_isRawInteger(t.raw)) {
      warnings.add(
          '${t.symbol.isEmpty ? t.contract : t.symbol}: balance is not an integer (${t.raw})');
      continue;
    }
    if (BigInt.parse(t.raw) <= BigInt.zero) continue;
    steps.add(MigrationStep(
      kind: StepKind.token,
      label: '${t.symbol.isEmpty ? t.contract : t.symbol} ${t.raw}',
      contract: t.contract,
      symbol: t.symbol,
      amount: t.raw,
    ));
  }

  if (steps.any((s) => s.kind == StepKind.token)) {
    warnings.add(
        'token moves use Ed25519 caller auth (the contract path is not PQ yet) and require an SRC-20 `transfer` method');
  }
  warnings.add(
      'contract roles, allowances and KYC SBTs are keyed by address and are NOT moved');

  return PqMigrationPlan(
      source: input.source,
      target: input.target,
      feeBp: feeBp,
      steps: steps,
      blocked: blocked,
      warnings: warnings);
}

// ── Journal ──────────────────────────────────────────────────────────────────

class PqMigrationJournal {
  final int version;
  final String source;
  final String target;
  final String chainId;
  final String startedAt;
  final String updatedAt;
  final List<JournalStep> steps;

  const PqMigrationJournal({
    this.version = 1,
    required this.source,
    required this.target,
    required this.chainId,
    required this.startedAt,
    required this.updatedAt,
    required this.steps,
  });

  PqMigrationJournal copyWith({String? updatedAt, List<JournalStep>? steps}) =>
      PqMigrationJournal(
        version: version,
        source: source,
        target: target,
        chainId: chainId,
        startedAt: startedAt,
        updatedAt: updatedAt ?? this.updatedAt,
        steps: steps ?? this.steps,
      );
}

/// Stable identity of a step across re-plans.
String pqStepKey({required StepKind kind, String? contract}) =>
    stepKey(kind: kind, contract: contract);

String pqJournalStepKey(JournalStep s) =>
    pqStepKey(kind: s.kind, contract: s.contract);

PqMigrationJournal newPqJournal(PqMigrationPlan plan, Object chainId,
    {DateTime? now}) {
  final ts = (now ?? DateTime.now()).toUtc().toIso8601String();
  return PqMigrationJournal(
    source: plan.source,
    target: plan.target,
    chainId: '$chainId',
    startedAt: ts,
    updatedAt: ts,
    steps: [
      for (final s in plan.steps)
        JournalStep(
          kind: s.kind,
          contract: s.contract,
          symbol: s.symbol,
          amount: s.amount,
          status: StepStatus.pending,
        ),
    ],
  );
}

/// Merge a fresh plan into an existing journal. Refuses a mismatched source or
/// target; keeps `done` steps with an unchanged amount (idempotent resume);
/// resets changed/failed steps to `pending`; marks vanished steps `skipped`.
PqMigrationJournal resumePqJournal(
    PqMigrationJournal existing, PqMigrationPlan plan,
    {DateTime? now}) {
  if (existing.source != plan.source || existing.target != plan.target) {
    throw ArgumentError(
        'journal is for ${existing.source} → ${existing.target}, not ${plan.source} → ${plan.target}');
  }
  final ts = (now ?? DateTime.now()).toUtc().toIso8601String();
  final previous = <String, JournalStep>{
    for (final s in existing.steps) pqJournalStepKey(s): s,
  };
  final planned = {
    for (final s in plan.steps) pqStepKey(kind: s.kind, contract: s.contract)
  };

  final steps = <JournalStep>[];
  for (final s in plan.steps) {
    final key = pqStepKey(kind: s.kind, contract: s.contract);
    final prev = previous[key];
    if (prev == null) {
      steps.add(JournalStep(
        kind: s.kind,
        contract: s.contract,
        symbol: s.symbol,
        amount: s.amount,
        status: StepStatus.pending,
        at: ts,
      ));
      continue;
    }
    if (prev.status == StepStatus.done && prev.amount == s.amount) {
      steps.add(prev.copyWith(at: ts));
      continue;
    }
    steps.add(prev.copyWith(
        amount: s.amount,
        status: StepStatus.pending,
        clearError: true,
        clearHash: true,
        at: ts));
  }

  for (final prev in existing.steps) {
    if (!planned.contains(pqJournalStepKey(prev)) &&
        prev.status != StepStatus.skipped) {
      steps.add(prev.copyWith(status: StepStatus.skipped, at: ts));
    }
  }

  return existing.copyWith(updatedAt: ts, steps: steps);
}

/// Record the outcome of one step. Returns a new journal (never mutates).
PqMigrationJournal markPqStep(
  PqMigrationJournal journal,
  String key,
  StepStatus status, {
  String? hash,
  String? error,
  DateTime? now,
}) {
  final ts = (now ?? DateTime.now()).toUtc().toIso8601String();
  var found = false;
  final steps = [
    for (final s in journal.steps)
      if (pqJournalStepKey(s) != key)
        s
      else
        ...(() {
          found = true;
          return [
            s.copyWith(
                status: status,
                hash: hash,
                error: error,
                clearError: error == null,
                at: ts),
          ];
        })(),
  ];
  if (!found) throw ArgumentError('no journal step for $key');
  return journal.copyWith(updatedAt: ts, steps: steps);
}

PqJournalProgress pqJournalProgress(PqMigrationJournal journal) {
  final total = journal.steps.length;
  final done = journal.steps.where((s) => s.status == StepStatus.done).length;
  final failed =
      journal.steps.where((s) => s.status == StepStatus.failed).length;
  final open = journal.steps
      .where((s) =>
          s.status == StepStatus.pending || s.status == StepStatus.failed)
      .length;
  return PqJournalProgress(
      done: done,
      total: total,
      failed: failed,
      complete: total > 0 && open == 0);
}

/// Progress summary for a PQ migration journal.
class PqJournalProgress {
  final int done;
  final int total;
  final int failed;
  final bool complete;
  const PqJournalProgress({
    required this.done,
    required this.total,
    required this.failed,
    required this.complete,
  });
}

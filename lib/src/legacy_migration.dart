/// v1 → v2 account migration planner and journal.
///
/// Mirrors `sdk/ts/src/legacy-migration.ts`. Only state that *can* be moved by
/// a signed transaction is planned; non-movable state (stake, contract roles,
/// KYC SBTs) is surfaced as warnings, never silently dropped.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'domain.dart';

/// Legacy v1 address length (`15` chars + `.sp`).
const int v1AddressLen = 15;

/// v2 address length (`25` chars + `.sp`).
const int v2FullLen = 25;

/// `state_machine.TRANSFER_FEE_BP`: 0.1% charged on top of the amount.
const int defaultFeeBp = 10;

/// A token balance held by the legacy account.
class TokenHolding {
  /// Contract `.sp` address (v1-width, e.g. `5XfdVY7rNu7a.sp`).
  final String contract;
  final String symbol;

  /// Raw balance in the token's smallest unit (decimal string).
  final String raw;

  const TokenHolding({
    required this.contract,
    required this.symbol,
    required this.raw,
  });
}

/// Inputs for [planMigration].
class MigrationInput {
  final String v1;
  final String v2;

  /// Spendable native balance in μSPC (decimal string).
  final String nativeAvailable;

  /// Native balance locked as stake in μSPC (reported, not moved).
  final String? nativeStaked;
  final List<TokenHolding> tokens;

  /// Fee in basis points; pass 0 on a zero-fee chain.
  final int? feeBp;

  const MigrationInput({
    required this.v1,
    required this.v2,
    required this.nativeAvailable,
    this.nativeStaked,
    this.tokens = const [],
    this.feeBp,
  });
}

enum StepKind { native, token }

enum StepStatus { pending, done, skipped, failed }

/// One planned move.
class MigrationStep {
  final StepKind kind;

  /// Human-readable label for logs.
  final String label;
  final String? contract;
  final String? symbol;

  /// Raw amount to move (μSPC for native, token units for tokens).
  final String amount;

  const MigrationStep({
    required this.kind,
    required this.label,
    this.contract,
    this.symbol,
    required this.amount,
  });
}

/// Result of [planMigration].
class MigrationPlan {
  final String v1;
  final String v2;
  final int feeBp;
  final List<MigrationStep> steps;

  /// Reasons a move cannot be planned at all (never silently dropped).
  final List<String> blocked;

  /// State that this tool cannot move; surfaced for the operator.
  final List<String> warnings;

  const MigrationPlan({
    required this.v1,
    required this.v2,
    required this.feeBp,
    required this.steps,
    required this.blocked,
    required this.warnings,
  });
}

/// Largest amount that leaves `amount + fee <= raw` with
/// `fee = floor(amount * bp / 10000)`.
BigInt amountAfterFee(BigInt raw, [int feeBp = defaultFeeBp]) {
  if (raw <= BigInt.zero) return BigInt.zero;
  if (feeBp <= 0) return raw;
  final bp = BigInt.from(feeBp);
  final tenK = BigInt.from(10000);
  var amount = (raw * tenK) ~/ (tenK + bp);
  // The closed form ignores fee rounding (floor), so the true maximum can be a
  // few units higher. Nudge up while the next unit is still affordable.
  for (var i = 0; i < 32; i++) {
    final next = amount + BigInt.one;
    if (next + (next * bp) ~/ tenK > raw) break;
    amount = next;
  }
  return amount;
}

/// `transferFee` exactly as the state machine computes it.
BigInt transferFee(BigInt amount, [int feeBp = defaultFeeBp]) {
  if (feeBp <= 0) return BigInt.zero;
  return (amount * BigInt.from(feeBp)) ~/ BigInt.from(10000);
}

bool _isRawInteger(String s) => RegExp(r'^[0-9]+$').hasMatch(s);

bool _isV1Address(String a) => a.length == v1AddressLen && a.endsWith('.sp');

bool _isV2Address(String a) => a.length == v2FullLen && a.endsWith('.sp');

/// Build an ordered plan. Pure: no I/O, safe to run offline and snapshot.
MigrationPlan planMigration(MigrationInput input) {
  final feeBp = input.feeBp ?? defaultFeeBp;
  final steps = <MigrationStep>[];
  final blocked = <String>[];
  final warnings = <String>[];

  if (!_isV1Address(input.v1)) {
    blocked.add(
        'source ${input.v1.isEmpty ? '<empty>' : input.v1} is not a v1 address ($v1AddressLen chars + .sp)');
  }
  if (!_isV2Address(input.v2)) {
    blocked.add(
        'target ${input.v2.isEmpty ? '<empty>' : input.v2} is not a v2 address ($v2FullLen chars + .sp)');
  }
  if (blocked.isNotEmpty) {
    return MigrationPlan(
        v1: input.v1,
        v2: input.v2,
        feeBp: feeBp,
        steps: steps,
        blocked: blocked,
        warnings: warnings);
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
        '$stakedμ is locked as stake; unstake first, then re-stake from the v2 address');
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
        'token moves are signed contract calls: each contract must expose the SRC-20 `transfer` method');
  }
  warnings.add(
      'contract roles, allowances and KYC SBTs are keyed by address and are NOT moved');

  return MigrationPlan(
      v1: input.v1,
      v2: input.v2,
      feeBp: feeBp,
      steps: steps,
      blocked: blocked,
      warnings: warnings);
}

/// Args string the SRC-20 `transfer` entrypoint parses: `"{to}|{raw}"`.
String tokenTransferArgs(String v2, String raw) => '$v2|$raw';

/// Message verified by `RpcServer.verifyContractCallerAuth`:
/// `"spc-contract-call-v1|{chain_id}|{contract}|{method}|{args}|{ts_ms}|{nonce}"`.
/// No hash — sign these exact UTF-8 bytes.
List<int> contractCallMessage(
  String contract,
  String method,
  String args,
  int timestampMs,
  int nonce,
  Object chainId,
) {
  return utf8.encode(
      'spc-contract-call-v1|$chainId|$contract|$method|$args|$timestampMs|$nonce');
}

/// Chain-id bound preimage for the native self-transfer (v2 signature domain).
Uint8List nativeMigrationPreimage(
  BigInt chainId,
  String v1,
  String v2,
  BigInt amount,
  BigInt nonce,
) {
  return transferPreimage(chainId, v1, v2, amount, nonce);
}

// ── Journal ──────────────────────────────────────────────────────────────────

class JournalStep {
  final StepKind kind;
  final String? contract;
  final String? symbol;
  final String amount;
  final StepStatus status;

  /// Transaction hash / contract-call hash once done.
  final String? hash;
  final String? error;

  /// ISO timestamp of the last state change.
  final String? at;

  const JournalStep({
    required this.kind,
    this.contract,
    this.symbol,
    required this.amount,
    required this.status,
    this.hash,
    this.error,
    this.at,
  });

  JournalStep copyWith({
    String? amount,
    StepStatus? status,
    bool clearHash = false,
    String? hash,
    String? error,
    bool clearError = false,
    String? at,
  }) {
    return JournalStep(
      kind: kind,
      contract: contract,
      symbol: symbol,
      amount: amount ?? this.amount,
      status: status ?? this.status,
      hash: clearHash ? null : (hash ?? this.hash),
      error: clearError ? null : (error ?? this.error),
      at: at ?? this.at,
    );
  }
}

class MigrationJournal {
  final int version;
  final String v1;
  final String v2;
  final String chainId;
  final String startedAt;
  final String updatedAt;
  final List<JournalStep> steps;

  const MigrationJournal({
    this.version = 1,
    required this.v1,
    required this.v2,
    required this.chainId,
    required this.startedAt,
    required this.updatedAt,
    required this.steps,
  });

  MigrationJournal copyWith({String? updatedAt, List<JournalStep>? steps}) =>
      MigrationJournal(
        version: version,
        v1: v1,
        v2: v2,
        chainId: chainId,
        startedAt: startedAt,
        updatedAt: updatedAt ?? this.updatedAt,
        steps: steps ?? this.steps,
      );
}

/// Stable identity of a step across re-plans.
String stepKey({required StepKind kind, String? contract}) =>
    kind == StepKind.token ? 'token:$contract' : 'native';

String journalStepKey(JournalStep s) =>
    stepKey(kind: s.kind, contract: s.contract);

MigrationJournal newJournal(MigrationPlan plan, Object chainId,
    {DateTime? now}) {
  final ts = (now ?? DateTime.now()).toUtc().toIso8601String();
  return MigrationJournal(
    v1: plan.v1,
    v2: plan.v2,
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

/// Merge a fresh plan into an existing journal.
MigrationJournal resumeJournal(MigrationJournal existing, MigrationPlan plan,
    {DateTime? now}) {
  if (existing.v1 != plan.v1 || existing.v2 != plan.v2) {
    throw ArgumentError(
        'journal is for ${existing.v1} → ${existing.v2}, not ${plan.v1} → ${plan.v2}');
  }
  final ts = (now ?? DateTime.now()).toUtc().toIso8601String();
  final previous = <String, JournalStep>{
    for (final s in existing.steps) journalStepKey(s): s,
  };
  final planned = {
    for (final s in plan.steps) stepKey(kind: s.kind, contract: s.contract)
  };

  final steps = <JournalStep>[];
  for (final s in plan.steps) {
    final key = stepKey(kind: s.kind, contract: s.contract);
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
    if (!planned.contains(journalStepKey(prev)) &&
        prev.status != StepStatus.skipped) {
      steps.add(prev.copyWith(status: StepStatus.skipped, at: ts));
    }
  }

  return existing.copyWith(updatedAt: ts, steps: steps);
}

/// Record the outcome of one step. Returns a new journal (never mutates).
MigrationJournal markStep(
  MigrationJournal journal,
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
      if (journalStepKey(s) != key)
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

class JournalProgress {
  final int done;
  final int total;
  final int failed;
  final bool complete;
  const JournalProgress({
    required this.done,
    required this.total,
    required this.failed,
    required this.complete,
  });
}

JournalProgress journalProgress(MigrationJournal journal) {
  final total = journal.steps.length;
  final done = journal.steps.where((s) => s.status == StepStatus.done).length;
  final failed =
      journal.steps.where((s) => s.status == StepStatus.failed).length;
  final open = journal.steps
      .where((s) =>
          s.status == StepStatus.pending || s.status == StepStatus.failed)
      .length;
  return JournalProgress(
      done: done,
      total: total,
      failed: failed,
      complete: total > 0 && open == 0);
}

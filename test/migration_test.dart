import 'package:sierpinskichain_sdk/sierpinskichain_sdk.dart';
import 'package:test/test.dart';

const v1 = '57UwQ6QfKqgK.sp';
const v2 = '6twJ7NGdpFm73sgy4jbmtp.sp';
final v3 = '${'1' * 44}.sp';

void main() {
  group('legacy migration: fees', () {
    test('amountAfterFee is maximal and within balance', () {
      for (final raw in [
        BigInt.one,
        BigInt.from(999),
        BigInt.from(1000),
        BigInt.from(1001),
        BigInt.from(1000000),
        BigInt.from(123456789),
        BigInt.one << 40,
      ]) {
        final amount = amountAfterFee(raw, 10);
        expect(amount + transferFee(amount, 10) <= raw, isTrue);
        expect(amount + BigInt.one + transferFee(amount + BigInt.one, 10) > raw,
            isTrue);
      }
    });

    test('zero fee moves the whole balance', () {
      expect(amountAfterFee(BigInt.from(1000000), 0), BigInt.from(1000000));
      expect(transferFee(BigInt.from(1000000), 0), BigInt.zero);
    });

    test('non-positive balances plan nothing', () {
      expect(amountAfterFee(BigInt.zero), BigInt.zero);
      expect(amountAfterFee(BigInt.from(-5)), BigInt.zero);
    });
  });

  group('legacy migration: planning', () {
    test('plans native + positive token steps', () {
      final plan = planMigration(const MigrationInput(
        v1: v1,
        v2: v2,
        nativeAvailable: '1000000',
        tokens: [
          TokenHolding(contract: '5XfdVY7rNu7a.sp', symbol: 'MYRT', raw: '250'),
          TokenHolding(
              contract: '7uuENZNytLPEKBh9A84FgS.sp', symbol: 'AUGR', raw: '0'),
        ],
      ));
      expect(plan.blocked, isEmpty);
      expect(plan.steps.map((s) => s.kind), [StepKind.native, StepKind.token]);
      expect(plan.steps[0].amount,
          amountAfterFee(BigInt.from(1000000)).toString());
      expect(plan.steps[1].contract, '5XfdVY7rNu7a.sp');
      expect(plan.steps[1].symbol, 'MYRT');
      expect(plan.steps[1].amount, '250');
    });

    test('reports locked stake', () {
      final plan = planMigration(const MigrationInput(
          v1: v1, v2: v2, nativeAvailable: '10', nativeStaked: '500'));
      expect(plan.warnings.join(' '), contains('500'));
      expect(plan.warnings.join(' '),
          matches(RegExp('unstake', caseSensitive: false)));
    });

    test('blocks malformed addresses', () {
      final plan = planMigration(const MigrationInput(
          v1: 'not-an-address', v2: 'short.sp', nativeAvailable: '1'));
      expect(plan.steps, isEmpty);
      expect(plan.blocked.length, 2);
    });

    test('warns when nothing spendable', () {
      final plan = planMigration(
          const MigrationInput(v1: v1, v2: v2, nativeAvailable: '0'));
      expect(plan.steps, isEmpty);
      expect(plan.warnings.join(' '),
          matches(RegExp('no spendable', caseSensitive: false)));
    });

    test('blocks when balance cannot cover fee', () {
      final plan = planMigration(const MigrationInput(
          v1: v1, v2: v2, nativeAvailable: '1', feeBp: 20000));
      expect(plan.steps, isEmpty);
      expect(
          plan.blocked.join(' '),
          matches(
              RegExp('smaller than the transfer fee', caseSensitive: false)));
    });

    test('dust below fee floor moves in full', () {
      final plan = planMigration(
          const MigrationInput(v1: v1, v2: v2, nativeAvailable: '1'));
      expect(plan.steps.length, 1);
      expect(plan.steps[0].amount, '1');
      expect(plan.blocked, isEmpty);
    });
  });

  group('legacy migration: signing material', () {
    test('token args are {to}|{raw}', () {
      expect(tokenTransferArgs(v2, '42'), '$v2|42');
    });

    test('contract call message is the chain-bound node string', () {
      final msg = contractCallMessage('5XfdVY7rNu7a.sp', 'transfer', '$v2|42',
          1700000000000, 1700000000001, 2);
      expect(String.fromCharCodes(msg),
          'spc-contract-call-v1|2|5XfdVY7rNu7a.sp|transfer|$v2|42|1700000000000|1700000000001');
    });

    test('native preimage is the chain-id bound v2 transfer preimage', () {
      final a = nativeMigrationPreimage(
          BigInt.one, v1, v2, BigInt.from(100), BigInt.from(7));
      final b = transferPreimage(
          BigInt.one, v1, v2, BigInt.from(100), BigInt.from(7));
      expect(a, b);
    });
  });

  group('legacy migration: journal', () {
    final plan = planMigration(const MigrationInput(
      v1: v1,
      v2: v2,
      nativeAvailable: '100000',
      tokens: [
        TokenHolding(contract: '5XfdVY7rNu7a.sp', symbol: 'MYRT', raw: '10')
      ],
    ));

    test('starts every step pending', () {
      final j = newJournal(plan, 2);
      expect(j.steps.map((s) => s.status),
          [StepStatus.pending, StepStatus.pending]);
      final p = journalProgress(j);
      expect(p.done, 0);
      expect(p.total, 2);
      expect(p.complete, isFalse);
    });

    test('resume keeps done steps with same amount', () {
      var j = newJournal(plan, 2);
      j = markStep(j, 'native', StepStatus.done, hash: '0xabc');
      final resumed = resumeJournal(j, plan);
      final native =
          resumed.steps.firstWhere((s) => journalStepKey(s) == 'native');
      expect(native.status, StepStatus.done);
      expect(native.hash, '0xabc');
    });

    test('resume re-opens a step when amount changed', () {
      var j = newJournal(plan, 2);
      j = markStep(j, 'native', StepStatus.done, hash: '0xabc');
      final bigger = planMigration(
          const MigrationInput(v1: v1, v2: v2, nativeAvailable: '200000'));
      final resumed = resumeJournal(j, bigger);
      final native =
          resumed.steps.firstWhere((s) => journalStepKey(s) == 'native');
      expect(native.status, StepStatus.pending);
      expect(native.hash, isNull);
      expect(native.amount, amountAfterFee(BigInt.from(200000)).toString());
    });

    test('steps missing from later plan are skipped', () {
      var j = newJournal(plan, 2);
      j = markStep(j, 'token:5XfdVY7rNu7a.sp', StepStatus.done, hash: '0xtok');
      final nativeOnly = planMigration(
          const MigrationInput(v1: v1, v2: v2, nativeAvailable: '100000'));
      final resumed = resumeJournal(j, nativeOnly);
      expect(
          resumed.steps
              .firstWhere((s) => journalStepKey(s) == 'token:5XfdVY7rNu7a.sp')
              .status,
          StepStatus.skipped);
    });

    test('refuses to resume for a different address pair', () {
      final j = newJournal(plan, 2);
      final other = planMigration(const MigrationInput(
          v1: '3z6SpmTQhEmn.sp', v2: v2, nativeAvailable: '1'));
      expect(() => resumeJournal(j, other), throwsArgumentError);
    });

    test('failures are retried and recorded', () {
      var j = newJournal(plan, 2);
      j = markStep(j, 'native', StepStatus.failed, error: 'insufficient funds');
      expect(journalProgress(j).failed, 1);
      final retried = resumeJournal(j, plan);
      final native =
          retried.steps.firstWhere((s) => journalStepKey(s) == 'native');
      expect(native.status, StepStatus.pending);
      expect(native.error, isNull);
    });

    test('completion requires every step done or skipped', () {
      var j = newJournal(plan, 2);
      j = markStep(j, 'native', StepStatus.done, hash: '0x1');
      j = markStep(j, 'token:5XfdVY7rNu7a.sp', StepStatus.skipped);
      expect(journalProgress(j).complete, isTrue);
    });

    test('markStep rejects unknown steps', () {
      expect(
          () => markStep(
              newJournal(plan, 2), 'token:unknown.sp', StepStatus.done),
          throwsArgumentError);
    });
  });

  group('planPqMigration', () {
    test('plans native move with fee deducted', () {
      final plan = planPqMigration(PqMigrationInput(
          source: v2, target: v3, nativeAvailable: '1001000', feeBp: 10));
      expect(plan.blocked, isEmpty);
      expect(plan.steps.length, 1);
      expect(plan.steps[0].kind, StepKind.native);
      expect(plan.steps[0].amount, '1000000');
    });

    test('needs no fee on a zero-fee chain', () {
      final plan = planPqMigration(PqMigrationInput(
          source: v2, target: v3, nativeAvailable: '500', feeBp: 0));
      expect(plan.steps[0].amount, '500');
    });

    test('blocks non-v3 target and same-address move', () {
      expect(
          planPqMigration(PqMigrationInput(
                  source: v2, target: v2, nativeAvailable: '10'))
              .blocked
              .length,
          greaterThan(0));
      expect(
          planPqMigration(PqMigrationInput(
                  source: v2, target: 'alice.sp', nativeAvailable: '10'))
              .blocked[0],
          contains('v3'));
    });

    test('reports stake and token moves', () {
      final plan = planPqMigration(PqMigrationInput(
        source: v2,
        target: v3,
        nativeAvailable: '0',
        nativeStaked: '42',
        tokens: const [
          TokenHolding(contract: '5XfdVY7rNu7a.sp', symbol: 'AUGR', raw: '900')
        ],
      ));
      expect(plan.steps.any((s) => s.kind == StepKind.token), isTrue);
      expect(plan.warnings.join(' '), contains('locked as stake'));
      expect(plan.warnings.join(' '), contains('Ed25519 caller auth'));
    });
  });

  group('PQ migration journal', () {
    test('resumes idempotently and retries failed steps', () {
      final plan = planPqMigration(
          PqMigrationInput(source: v2, target: v3, nativeAvailable: '1001000'));
      var journal = newPqJournal(plan, 2);
      journal = markPqStep(journal, 'native', StepStatus.done, hash: 'aa');

      final resumed = resumePqJournal(journal, plan);
      expect(resumed.steps[0].status, StepStatus.done);
      expect(resumed.steps[0].hash, 'aa');
      expect(pqJournalProgress(resumed).complete, isTrue);

      final changed = planPqMigration(
          PqMigrationInput(source: v2, target: v3, nativeAvailable: '2002000'));
      final replanned = resumePqJournal(journal, changed);
      expect(replanned.steps[0].status, StepStatus.pending);
      expect(replanned.steps[0].hash, isNull);

      final failed = markPqStep(
          journal, pqStepKey(kind: StepKind.native), StepStatus.failed,
          error: 'nope');
      expect(pqJournalProgress(failed).failed, 1);
      expect(pqJournalProgress(failed).complete, isFalse);
    });

    test('refuses a journal for a different target', () {
      final plan = planPqMigration(PqMigrationInput(
          source: v2, target: v3, nativeAvailable: '10', feeBp: 0));
      final journal = newPqJournal(plan, 2);
      final other = planPqMigration(PqMigrationInput(
          source: v2,
          target: '${'2' * 44}.sp',
          nativeAvailable: '10',
          feeBp: 0));
      expect(() => resumePqJournal(journal, other), throwsArgumentError);
    });
  });
}

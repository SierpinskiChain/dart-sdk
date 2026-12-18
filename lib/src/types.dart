/// Shared client types — escrow, multisig and confidential pool — mirroring
/// `sdk/ts/src/types.ts` and `sdk/ts/src/confidential.ts`.
library;

// ── Escrow ──────────────────────────────────────────────────────────────────

class CreateEscrowParams {
  final BigInt? escrowId;
  final String mode; // '2of2' | '2of3'
  final Object buyer; // String | BigInt
  final Object seller;
  final Object? arbiter;
  final BigInt amount;
  final BigInt? autoRefundAt;

  const CreateEscrowParams({
    this.escrowId,
    required this.mode,
    required this.buyer,
    required this.seller,
    this.arbiter,
    required this.amount,
    this.autoRefundAt,
  });
}

class EscrowActionParams {
  final BigInt escrowId;
  final Object? actor;
  const EscrowActionParams({required this.escrowId, this.actor});
}

class ResolveDisputeParams {
  final BigInt escrowId;
  final Object actor;
  final String outcome; // 'release' | 'refund'
  const ResolveDisputeParams({
    required this.escrowId,
    required this.outcome,
    required this.actor,
  });
}

class GetEscrowParams {
  final BigInt escrowId;
  final BigInt? now;
  const GetEscrowParams({required this.escrowId, this.now});
}

class EscrowRecord {
  final bool accepted;
  final BigInt escrowId;
  final String mode;
  final String status;
  final BigInt buyer;
  final BigInt seller;
  final BigInt arbiter;
  final BigInt amount;
  final BigInt createdAt;
  final BigInt autoRefundAt;
  final BigInt fundedAt;
  final BigInt closedAt;
  final String settlement;

  const EscrowRecord({
    required this.accepted,
    required this.escrowId,
    required this.mode,
    required this.status,
    required this.buyer,
    required this.seller,
    required this.arbiter,
    required this.amount,
    required this.createdAt,
    required this.autoRefundAt,
    required this.fundedAt,
    required this.closedAt,
    required this.settlement,
  });
}

class EscrowMutationResult {
  final bool accepted;
  final BigInt escrowId;
  final String status;
  final bool? settled;
  final String? outcome;

  const EscrowMutationResult({
    required this.accepted,
    required this.escrowId,
    required this.status,
    this.settled,
    this.outcome,
  });
}

// ── Multi-sig ───────────────────────────────────────────────────────────────

class MultisigSigner {
  final int index;
  final String address;
  const MultisigSigner({required this.index, required this.address});
}

class MultisigAccount {
  final int id;
  final List<MultisigSigner> signers;
  final List<String> signerAddresses;
  final int signerCount;
  final int threshold;
  final int nonce;
  final String? address;

  const MultisigAccount({
    required this.id,
    required this.signers,
    required this.signerAddresses,
    required this.signerCount,
    required this.threshold,
    required this.nonce,
    this.address,
  });
}

class MultisigPendingTx {
  final int id;
  final int accountId;
  final String proposalType;
  final String data;
  final List<int> approvals;
  final int proposerIndex;
  final int createdAt;
  final int expiresAt;
  final String status;

  const MultisigPendingTx({
    required this.id,
    required this.accountId,
    required this.proposalType,
    required this.data,
    required this.approvals,
    required this.proposerIndex,
    required this.createdAt,
    required this.expiresAt,
    required this.status,
  });
}

class CreateMultisigParams {
  final List<String> signers;
  final int threshold;
  const CreateMultisigParams({required this.signers, required this.threshold});
}

class CreateMultisigResult {
  final bool accepted;
  final int accountId;
  const CreateMultisigResult({required this.accepted, required this.accountId});
}

class ProposeMultisigTxParams {
  final int accountId;
  final String proposalType;
  final String dataB64;
  const ProposeMultisigTxParams({
    required this.accountId,
    required this.proposalType,
    required this.dataB64,
  });
}

class ProposeMultisigTxResult {
  final bool accepted;
  final int txId;
  const ProposeMultisigTxResult({required this.accepted, required this.txId});
}

class ApproveMultisigTxParams {
  final int accountId;
  final int txId;
  const ApproveMultisigTxParams({required this.accountId, required this.txId});
}

class ApproveMultisigTxResult {
  final bool accepted;
  final bool thresholdMet;
  const ApproveMultisigTxResult(
      {required this.accepted, required this.thresholdMet});
}

class ExecuteMultisigTxParams {
  final int accountId;
  final int txId;
  const ExecuteMultisigTxParams({required this.accountId, required this.txId});
}

class ExecuteMultisigTxResult {
  final bool accepted;
  final int accountId;
  final int txId;
  const ExecuteMultisigTxResult({
    required this.accepted,
    required this.accountId,
    required this.txId,
  });
}

class GetMultisigPendingTxsParams {
  final int accountId;
  const GetMultisigPendingTxsParams({required this.accountId});
}

class CancelMultisigTxParams {
  final int accountId;
  final int txId;
  const CancelMultisigTxParams({required this.accountId, required this.txId});
}

class RevokeMultisigApprovalParams {
  final int accountId;
  final int txId;
  const RevokeMultisigApprovalParams(
      {required this.accountId, required this.txId});
}

class MultisigActionResult {
  final bool accepted;
  final int accountId;
  final int txId;
  const MultisigActionResult({
    required this.accepted,
    required this.accountId,
    required this.txId,
  });
}

// ── Confidential pool ───────────────────────────────────────────────────────

class ConfidentialPoolInfo {
  final bool enabled;
  final String? root;
  final int escrow;
  final int fees;
  final int notes;
  final int? anchors;

  const ConfidentialPoolInfo({
    required this.enabled,
    this.root,
    required this.escrow,
    required this.fees,
    required this.notes,
    this.anchors,
  });
}

class EnableConfidentialParams {
  final String token;
  final String from;
  final bool? enable;
  const EnableConfidentialParams(
      {required this.token, required this.from, this.enable});
}

class ShieldParams {
  final String token;
  final String from;
  final Object amount; // BigInt | int
  final String commitment;
  final String dummyCommitment;
  final String proof;

  const ShieldParams({
    required this.token,
    required this.from,
    required this.amount,
    required this.commitment,
    required this.dummyCommitment,
    required this.proof,
  });
}

class ConfidentialTransferParams {
  final String token;
  final String from;
  final Object? fee;
  final String anchor;
  final List<String> nullifiers; // 2
  final List<String> commitments; // 2
  final String proof;

  const ConfidentialTransferParams({
    required this.token,
    required this.from,
    this.fee,
    required this.anchor,
    required this.nullifiers,
    required this.commitments,
    required this.proof,
  });
}

class UnshieldParams extends ConfidentialTransferParams {
  final Object exitAmount;
  final String to;

  const UnshieldParams({
    required super.token,
    required super.from,
    super.fee,
    required super.anchor,
    required super.nullifiers,
    required super.commitments,
    required super.proof,
    required this.exitAmount,
    required this.to,
  });
}

class ConfidentialOpResult {
  final String status;
  final String? proofDigest;
  const ConfidentialOpResult({required this.status, this.proofDigest});
}

class ProofUploadResult {
  final String proofDigest;
  final int bytes;
  const ProofUploadResult({required this.proofDigest, required this.bytes});
}

class NullifierStatus {
  final bool spent;
  const NullifierStatus({required this.spent});
}

class PoolLeaves {
  final int count;
  final int from;
  final List<PoolLeaf> leaves;
  const PoolLeaves(
      {required this.count, required this.from, required this.leaves});
}

class PoolLeaf {
  final int index;
  final String commitment;
  const PoolLeaf({required this.index, required this.commitment});
}

// ── Events / WebSocket ──────────────────────────────────────────────────────

/// An escrow state-change event delivered over `subscribeEscrowEvents`.
class EscrowEvent {
  final String action;
  final BigInt escrowId;
  final String status;
  final BigInt buyer;
  final BigInt seller;
  final BigInt amount;
  final BigInt timestamp;
  final Object? raw;
  const EscrowEvent({
    required this.action,
    required this.escrowId,
    required this.status,
    required this.buyer,
    required this.seller,
    required this.amount,
    required this.timestamp,
    this.raw,
  });
}

/// Client-side filter for [EscrowEvent]s.
class EscrowEventFilter {
  final String? action;
  final BigInt? escrowId;
  final String? status;
  const EscrowEventFilter({this.action, this.escrowId, this.status});
}

/// A real-time node event (`block` or `transaction`).
class NodeEvent {
  final String type; // 'block' | 'transaction'
  final Map<String, dynamic> data;
  const NodeEvent(this.type, this.data);
  bool get isBlock => type == 'block';
  bool get isTransaction => type == 'transaction';
}

// ── Blocks / transactions ───────────────────────────────────────────────────

/// A block header plus its transaction hashes.
class Block {
  final int height;
  final String hash;
  final String parentHash;
  final int timestamp;
  final List<String> transactions;
  final String validator;
  const Block({
    required this.height,
    required this.hash,
    required this.parentHash,
    required this.timestamp,
    required this.transactions,
    required this.validator,
  });

  factory Block.fromJson(Map<String, dynamic> m) => Block(
        height: int.tryParse('${m['height'] ?? 0}') ?? 0,
        hash: '${m['hash'] ?? ''}',
        parentHash: '${m['parentHash'] ?? m['parent_hash'] ?? ''}',
        timestamp: int.tryParse('${m['timestamp'] ?? 0}') ?? 0,
        transactions: [
          for (final t in (m['transactions'] as List? ?? const []))
            t is Map ? '${t['hash'] ?? ''}' : '$t',
        ],
        validator: '${m['validator'] ?? ''}',
      );
}

/// A transaction as returned by `getTransaction`.
class Transaction {
  final String hash;
  final String from;
  final String to;
  final BigInt amount;
  final BigInt nonce;
  final String signature;
  final String pubkey;
  final int? blockHeight;
  final String status;
  const Transaction({
    required this.hash,
    required this.from,
    required this.to,
    required this.amount,
    required this.nonce,
    required this.signature,
    required this.pubkey,
    this.blockHeight,
    required this.status,
  });

  factory Transaction.fromJson(Map<String, dynamic> m) => Transaction(
        hash: '${m['hash'] ?? ''}',
        from: '${m['from'] ?? ''}',
        to: '${m['to'] ?? ''}',
        amount: BigInt.tryParse('${m['amount'] ?? 0}') ?? BigInt.zero,
        nonce: BigInt.tryParse('${m['nonce'] ?? 0}') ?? BigInt.zero,
        signature: '${m['signature'] ?? ''}',
        pubkey: '${m['pubkey'] ?? ''}',
        blockHeight: m['block_height'] != null
            ? int.tryParse('${m['block_height']}')
            : (m['blockHeight'] != null
                ? int.tryParse('${m['blockHeight']}')
                : null),
        status: '${m['status'] ?? 'pending'}',
      );
}

/// Result of [SierpinskiClient.getBalanceFull].
class BalanceResult {
  final String address;
  final BigInt balance;
  const BalanceResult({required this.address, required this.balance});
}

/// Escrow mutation events from `subscribeEscrowEvents`.
typedef EscrowEventHandler = void Function(EscrowEvent event);
typedef NodeEventHandler = void Function(NodeEvent event);
typedef UnsubscribeFn = void Function();

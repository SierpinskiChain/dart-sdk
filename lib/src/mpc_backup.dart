/// Encrypted client-share (`D1`) backup (MPC.md §8.3).
/// Mirrors `sdk/ts/src/mpc-backup.ts`.
///
/// The mnemonic is a backup-encryption key: HKDF over the mnemonic entropy
/// seals a copy of `D1`. AES-256-GCM with additional authenticated data
/// binding the ciphertext to `account | group_pubkey | policy_id`.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart' as cg;

import 'mpc_bytes.dart';
import 'mpc_types.dart';
import 'wallet_mnemonic.dart';

const int backupVersion = 1;
final List<int> _kdfInfo = utf8.encode('SPC/mpc/backup/v1/d1');
final List<int> _aadDomain = utf8.encode('SPC/mpc/backup/v1|');
const int _saltBytes = 16;
const int _ivBytes = 12;

final cg.AesGcm _aes = cg.AesGcm.with256bits();
final cg.Hkdf _hkdf = cg.Hkdf(hmac: cg.Hmac.sha256(), outputLength: 32);

class EncryptedShareBlob {
  final int v;
  final String alg;
  final String kdf;

  /// base64
  final String iv;

  /// base64 of ciphertext || GCM tag
  final String ct;

  const EncryptedShareBlob({
    this.v = backupVersion,
    this.alg = 'AES-256-GCM',
    this.kdf = 'hkdf-sha256',
    required this.iv,
    required this.ct,
  });

  Map<String, Object?> toJson() =>
      {'v': v, 'alg': alg, 'kdf': kdf, 'iv': iv, 'ct': ct};

  factory EncryptedShareBlob.fromJson(Map<String, dynamic> m) =>
      EncryptedShareBlob(
        v: int.tryParse('${m['v'] ?? backupVersion}') ?? backupVersion,
        alg: '${m['alg'] ?? 'AES-256-GCM'}',
        kdf: '${m['kdf'] ?? 'hkdf-sha256'}',
        iv: '${m['iv'] ?? ''}',
        ct: '${m['ct'] ?? ''}',
      );
}

class ShareBackup {
  final int version;

  /// `.sp` account the share belongs to.
  final String account;

  /// Group public key (hex) — the account must derive from it.
  final String groupPubkey;
  final String policyId;
  final int createdAtMs;

  /// base64 HKDF salt
  final String salt;
  final EncryptedShareBlob cipher;

  const ShareBackup({
    this.version = backupVersion,
    required this.account,
    required this.groupPubkey,
    required this.policyId,
    required this.createdAtMs,
    required this.salt,
    required this.cipher,
  });

  ShareBackup copyWith({String? account}) => ShareBackup(
        version: version,
        account: account ?? this.account,
        groupPubkey: groupPubkey,
        policyId: policyId,
        createdAtMs: createdAtMs,
        salt: salt,
        cipher: cipher,
      );

  Map<String, Object?> toJson() => {
        'version': version,
        'account': account,
        'group_pubkey': groupPubkey,
        'policy_id': policyId,
        'created_at_ms': createdAtMs,
        'salt': salt,
        'cipher': cipher.toJson(),
      };

  factory ShareBackup.fromJson(Map<String, dynamic> m) => ShareBackup(
        version:
            int.tryParse('${m['version'] ?? backupVersion}') ?? backupVersion,
        account: '${m['account'] ?? ''}',
        groupPubkey: '${m['group_pubkey'] ?? ''}',
        policyId: '${m['policy_id'] ?? ''}',
        createdAtMs: int.tryParse('${m['created_at_ms'] ?? 0}') ?? 0,
        salt: '${m['salt'] ?? ''}',
        cipher: EncryptedShareBlob.fromJson(m['cipher'] is Map
            ? Map<String, dynamic>.from(m['cipher'] as Map)
            : const {}),
      );
}

class ShareBackupMeta {
  final String account;
  final String groupPubkeyHex;
  final String policyId;
  const ShareBackupMeta({
    required this.account,
    required this.groupPubkeyHex,
    required this.policyId,
  });
}

/// Derive the 32-byte AES-GCM backup key from a mnemonic + salt (HKDF-SHA256).
Future<Uint8List> deriveBackupKeyBytes(String mnemonic, Uint8List salt) async {
  final words = mnemonic.trim().split(RegExp(r'\s+'));
  final entropy = mnemonicToEntropyAny(words);
  if (entropy == null) {
    mpcFail('UNAUTHORIZED',
        'mnemonic is invalid; it cannot unlock the client-share backup');
  }
  final derived = await _hkdf.deriveKey(
    secretKey: cg.SecretKey(entropy),
    nonce: salt,
    info: _kdfInfo,
  );
  final bytes = await derived.extractBytes();
  return Uint8List.fromList(bytes);
}

/// Seal arbitrary bytes under [key] (AES-256-GCM).
Future<EncryptedShareBlob> sealBytes(
  Uint8List plaintext,
  Uint8List key,
  Uint8List aad,
) async {
  final iv = mpcRandomBytes(_ivBytes);
  final box = await _aes.encrypt(
    plaintext,
    secretKey: cg.SecretKey(key),
    nonce: iv,
    aad: aad,
  );
  final ct = Uint8List.fromList([...box.cipherText, ...box.mac.bytes]);
  return EncryptedShareBlob(
    iv: mpcBytesToBase64(iv),
    ct: mpcBytesToBase64(ct),
  );
}

/// Open a sealed blob. Fails closed on wrong key or tampered metadata.
Future<Uint8List> openBytes(
    EncryptedShareBlob blob, Uint8List key, Uint8List aad) async {
  try {
    final iv = mpcBase64ToBytes(blob.iv);
    final ct = mpcBase64ToBytes(blob.ct);
    final macBytes = ct.sublist(ct.length - 16);
    final cipherText = ct.sublist(0, ct.length - 16);
    final clear = await _aes.decrypt(
      cg.SecretBox(cipherText, nonce: iv, mac: cg.Mac(macBytes)),
      secretKey: cg.SecretKey(key),
      aad: aad,
    );
    return Uint8List.fromList(clear);
  } on MpcError {
    rethrow;
  } catch (_) {
    mpcFail('UNAUTHORIZED',
        'backup could not be decrypted (wrong mnemonic or tampered backup)');
  }
}

/// Encrypt the client share under a mnemonic-derived key.
Future<ShareBackup> exportShareBackup(
  Uint8List share,
  String mnemonic,
  ShareBackupMeta meta, {
  int? createdAtMs,
}) async {
  final salt = mpcRandomBytes(_saltBytes);
  final key = await deriveBackupKeyBytes(mnemonic, salt);
  final cipher = await sealBytes(share, key, shareAad(meta));
  return ShareBackup(
    account: meta.account,
    groupPubkey: meta.groupPubkeyHex.toLowerCase(),
    policyId: meta.policyId,
    createdAtMs: createdAtMs ?? DateTime.now().millisecondsSinceEpoch,
    salt: mpcBytesToBase64(salt),
    cipher: cipher,
  );
}

/// Decrypt a backup back to the client share.
Future<Uint8List> importShareBackup(ShareBackup backup, String mnemonic) async {
  if (backup.version != backupVersion) {
    mpcFail('INVALID_ENVELOPE', 'unsupported backup version ${backup.version}');
  }
  final salt = mpcBase64ToBytes(backup.salt);
  final key = await deriveBackupKeyBytes(mnemonic, salt);
  return openBytes(
      backup.cipher,
      key,
      shareAad(ShareBackupMeta(
        account: backup.account,
        groupPubkeyHex: backup.groupPubkey,
        policyId: backup.policyId,
      )));
}

/// True when [mnemonic] can open [backup]. Never throws.
Future<bool> verifyShareBackup(ShareBackup backup, String mnemonic) async {
  try {
    await importShareBackup(backup, mnemonic);
    return true;
  } catch (_) {
    return false;
  }
}

/// Re-seal an existing backup under a new mnemonic (rotation).
Future<ShareBackup> rotateBackupMnemonic(
  ShareBackup backup,
  String oldMnemonic,
  String newMnemonic, {
  int? createdAtMs,
}) async {
  final share = await importShareBackup(backup, oldMnemonic);
  return exportShareBackup(
    share,
    newMnemonic,
    ShareBackupMeta(
      account: backup.account,
      groupPubkeyHex: backup.groupPubkey,
      policyId: backup.policyId,
    ),
    createdAtMs: createdAtMs,
  );
}

// ── Backup kit (P14-T19) ─────────────────────────────────────────────────────

class BackupSet {
  final int version;
  final String account;
  final String groupPubkey;
  final String policyId;
  final int createdAtMs;
  final List<ShareBackup> backups;

  const BackupSet({
    this.version = 1,
    required this.account,
    required this.groupPubkey,
    required this.policyId,
    required this.createdAtMs,
    required this.backups,
  });

  Map<String, Object?> toJson() => {
        'version': version,
        'account': account,
        'group_pubkey': groupPubkey,
        'policy_id': policyId,
        'created_at_ms': createdAtMs,
        'backups': [for (final b in backups) b.toJson()],
      };

  /// Copy with one backup's account replaced (used by tests / tamper checks).
  BackupSet copyWith({List<ShareBackup>? backups}) => BackupSet(
        version: version,
        account: account,
        groupPubkey: groupPubkey,
        policyId: policyId,
        createdAtMs: createdAtMs,
        backups: backups ?? this.backups,
      );
}

/// Create a backup kit with [copies] independently-salted backups (min 2).
Future<BackupSet> createBackupSet(
  Uint8List share,
  String mnemonic,
  ShareBackupMeta meta, {
  int copies = 2,
  int? createdAtMs,
}) async {
  if (copies < 2) {
    mpcFail('INVALID_ENVELOPE', 'a backup kit requires at least two copies');
  }
  final ts = createdAtMs ?? DateTime.now().millisecondsSinceEpoch;
  final backups = <ShareBackup>[];
  for (var i = 0; i < copies; i++) {
    backups
        .add(await exportShareBackup(share, mnemonic, meta, createdAtMs: ts));
  }
  return BackupSet(
    account: meta.account,
    groupPubkey: meta.groupPubkeyHex.toLowerCase(),
    policyId: meta.policyId,
    createdAtMs: ts,
    backups: backups,
  );
}

class BackupSetVerification {
  final bool ok;
  final int valid;
  final int total;
  const BackupSetVerification(
      {required this.ok, required this.valid, required this.total});
}

/// Verify every copy; `ok` requires all copies to open under [mnemonic].
Future<BackupSetVerification> verifyBackupSet(
    BackupSet set, String mnemonic) async {
  var valid = 0;
  for (final backup in set.backups) {
    if (await verifyShareBackup(backup, mnemonic)) valid += 1;
  }
  return BackupSetVerification(
      ok: valid == set.backups.length, valid: valid, total: set.backups.length);
}

/// Serialize a kit for storage (contains ciphertext only, never the share).
String encodeBackupSet(BackupSet set) => jsonEncode(set.toJson());

/// Parse and validate a stored kit.
BackupSet decodeBackupSet(Object raw) {
  Object? value = raw;
  if (raw is String) {
    try {
      value = jsonDecode(raw);
    } catch (_) {
      mpcFail('INVALID_ENVELOPE', 'backup kit is not valid JSON');
    }
  }
  if (value is! Map) {
    mpcFail(
        'INVALID_ENVELOPE', 'backup kit is missing required fields or copies');
  }
  final o = Map<String, dynamic>.from(value);
  final backupsRaw = o['backups'];
  if (o['version'] != 1 ||
      o['account'] is! String ||
      o['group_pubkey'] is! String ||
      o['policy_id'] is! String ||
      backupsRaw is! List ||
      backupsRaw.length < 2) {
    mpcFail(
        'INVALID_ENVELOPE', 'backup kit is missing required fields or copies');
  }
  return BackupSet(
    account: o['account'] as String,
    groupPubkey: o['group_pubkey'] as String,
    policyId: o['policy_id'] as String,
    createdAtMs: int.tryParse('${o['created_at_ms'] ?? 0}') ?? 0,
    backups: [
      for (final b in backupsRaw)
        if (b is Map) ShareBackup.fromJson(Map<String, dynamic>.from(b)),
    ],
  );
}

/// Additional authenticated data binding a sealed share to its account/group.
Uint8List shareAad(ShareBackupMeta meta) => mpcConcatBytes([
      Uint8List.fromList(_aadDomain),
      Uint8List.fromList(utf8.encode(meta.account)),
      Uint8List.fromList(utf8.encode('|')),
      Uint8List.fromList(utf8.encode(meta.groupPubkeyHex.toLowerCase())),
      Uint8List.fromList(utf8.encode('|')),
      Uint8List.fromList(utf8.encode(meta.policyId)),
    ]);

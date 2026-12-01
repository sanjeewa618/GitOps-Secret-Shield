# Disaster Recovery & Backup Guide – GitOps Secret Shield (Phase 4)

## 1. PostgreSQL Backup & Restore

### Automated Backup (`scripts/backup_postgres.ps1`)
- Uses `pg_dump -Fc` (PostgreSQL custom archive format, compressed & verifiable).
- Verifies every archive immediately with `pg_restore --list`.
- Never passes database passwords on the command line.
- Retains the latest `7` backups by default (`-RetentionCount`).

```powershell
.\scripts\backup_postgres.ps1
```

### Isolated Restore (`scripts/restore_postgres.ps1`)
- Restores into an isolated verification database (`secret_shield_restore_test`), refusing to overwrite `secret_shield`.
- Verifies table integrity and `incidents` row counts.

```powershell
.\scripts\restore_postgres.ps1 -BackupFile .\backups\postgres\secret_shield_YYYYMMDD_HHMMSS.dump
```

---

## 2. HashiCorp Vault Disaster Recovery

### Storage Backend & Persistence
- **Development (`docker-compose.yml`)**: Runs `hashicorp/vault:1.15` in **in-memory `-dev` mode**. Data is **ephemeral** and does not persist across container recreation.
- **Production (`docker-compose.prod.yml` + `vault/config/vault.hcl`)**: Uses `storage "file"` mounted to the named Docker volume `vault_data` (`/vault/data`).

### Backup Limitations & Recovery Procedure
1. **KV v2 export alone is NOT a complete Vault DR strategy**: It does not back up Vault policies, auth methods, audit devices, or seal/encryption metadata.
2. **File Storage Backend (`vault/config/vault.hcl`)**:
   - The `file` backend does not provide Raft `vault operator raft snapshot save`.
   - Safe recovery requires:
     1. Quiescing writes / stopping the Vault container briefly (or using filesystem-level volume snapshots on `vault_data`).
     2. Backing up the encrypted `vault_data` volume (`/vault/data`) securely at rest.
     3. Restoring `vault_data` to the target host and starting Vault.
3. **Seal / Unseal Considerations**:
   - Production Vault starts **sealed**.
   - Store Shamir unseal keys in separate offline/KMS-protected locations (never in `.env` or Git).
   - After restore, run `vault operator unseal` with the threshold number of unseal keys before starting the FastAPI backend.

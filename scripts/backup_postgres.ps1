<#
.SYNOPSIS
  GitOps Secret Shield - Automated PostgreSQL Backup Script (Phase 4)
  Creates timestamped custom-format (.dump) backups via pg_dump, verifies integrity
  with pg_restore --list, and applies retention cleanup. Never passes passwords in CLI args.
#>
param(
    [string]$ContainerName = "secret-shield-postgres",
    [string]$DbUser = "postgres",
    [string]$DbName = "secret_shield",
    [string]$BackupDir = "$PSScriptRoot\..\backups\postgres",
    [int]$RetentionCount = 7
)

$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Force -Path $BackupDir | Out-Null

$Timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
$BackupFile = Join-Path $BackupDir "${DbName}_${Timestamp}.dump"

Write-Host "[*] Starting PostgreSQL custom-format backup for '$DbName'..."
docker exec $ContainerName pg_dump -U $DbUser -d $DbName -Fc --no-owner --no-acl -f "/tmp/backup_${Timestamp}.dump"
if ($LASTEXITCODE -ne 0) { throw "pg_dump failed inside container $ContainerName" }

docker cp "${ContainerName}:/tmp/backup_${Timestamp}.dump" $BackupFile
docker exec $ContainerName rm -f "/tmp/backup_${Timestamp}.dump"

if (-not (Test-Path $BackupFile) -or (Get-Item $BackupFile).Length -eq 0) {
    throw "Backup file is missing or empty: $BackupFile"
}

# Verify archive readability
docker cp $BackupFile "${ContainerName}:/tmp/verify_${Timestamp}.dump"
$listOut = docker exec $ContainerName pg_restore --list "/tmp/verify_${Timestamp}.dump"
docker exec $ContainerName rm -f "/tmp/verify_${Timestamp}.dump"
if ($LASTEXITCODE -ne 0 -or -not $listOut) {
    throw "Backup archive verification (pg_restore --list) failed"
}

Write-Host "[OK] Backup created & verified: $BackupFile ($((Get-Item $BackupFile).Length) bytes)"

# Retention policy: keep newest $RetentionCount backups
$oldBackups = Get-ChildItem -Path $BackupDir -Filter "${DbName}_*.dump" | Sort-Object LastWriteTime -Descending | Select-Object -Skip $RetentionCount
foreach ($old in $oldBackups) {
    Remove-Item $old.FullName -Force
    Write-Host "[CLEANUP] Removed expired backup: $($old.Name)"
}

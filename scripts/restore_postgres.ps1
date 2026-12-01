<#
.SYNOPSIS
  GitOps Secret Shield - Isolated PostgreSQL Restore Script (Phase 4)
  Restores a .dump backup into a SEPARATE isolated database (never overwrites primary DB).
#>
param(
    [Parameter(Mandatory=$true)]
    [string]$BackupFile,
    [string]$ContainerName = "secret-shield-postgres",
    [string]$DbUser = "postgres",
    [string]$TargetDb = "secret_shield_restore_test"
)

$ErrorActionPreference = "Stop"
if ($TargetDb -eq "secret_shield") {
    throw "Refusing to overwrite primary database 'secret_shield'. Specify an isolated TargetDb."
}
if (-not (Test-Path $BackupFile)) {
    throw "Backup file not found: $BackupFile"
}

Write-Host "[*] Recreating isolated target database '$TargetDb'..."
docker exec $ContainerName psql -U $DbUser -d postgres -c "DROP DATABASE IF EXISTS ${TargetDb};"
docker exec $ContainerName psql -U $DbUser -d postgres -c "CREATE DATABASE ${TargetDb};"

$Stamp = Get-Date -Format "yyyyMMddHHmmss"
docker cp $BackupFile "${ContainerName}:/tmp/restore_${Stamp}.dump"
docker exec $ContainerName pg_restore -U $DbUser -d $TargetDb --no-owner --no-acl "/tmp/restore_${Stamp}.dump"
docker exec $ContainerName rm -f "/tmp/restore_${Stamp}.dump"

Write-Host "[*] Verifying restored incident records in '$TargetDb'..."
$count = docker exec $ContainerName psql -U $DbUser -d $TargetDb -t -A -c "SELECT COUNT(*) FROM incidents;"
Write-Host "[OK] Isolated restore verified. Incidents count in '$TargetDb': $count"

param(
    [string]$Project = "securewaste",
    [string]$EnvFile = ".env.deploy"
)

$ErrorActionPreference = "Stop"
Set-Location (Split-Path $PSScriptRoot -Parent)

New-Item -ItemType Directory -Force instance/backups | Out-Null

$name = "backup-$(Get-Date -Format 'yyyyMMdd-HHmmss').dump"
$remote = "/tmp/$name"
$destination = "instance/backups/$name"

docker compose --env-file $EnvFile -p $Project exec -T db pg_dump -U securewaste -d securewaste_cloud -Fc -f $remote

if ($LASTEXITCODE -ne 0) {
    throw "Backup failed."
}

docker compose --env-file $EnvFile -p $Project cp "db:$remote" $destination

if ($LASTEXITCODE -ne 0) {
    throw "Backup export failed."
}

docker compose --env-file $EnvFile -p $Project exec -T db rm -f $remote

Write-Host "Backup saved: $destination"

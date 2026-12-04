$ErrorActionPreference = "Stop"
Set-Location (Split-Path $PSScriptRoot -Parent)

$Project = "securewaste"
$EnvFile = ".env.deploy"

function Invoke-Compose {
    & docker compose --env-file $EnvFile -p $Project @args
    if ($LASTEXITCODE -ne 0) {
        throw "Docker Compose command failed."
    }
}

function New-Secret([int]$Size) {
    $bytes = New-Object byte[] $Size
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $rng.GetBytes($bytes)
        return ([BitConverter]::ToString($bytes)).Replace("-", "").ToLower()
    } finally {
        $rng.Dispose()
    }
}

New-Item -ItemType Directory -Force instance | Out-Null

if (!(Test-Path $EnvFile)) {
    @(
        "SECUREWASTE_SECRET_KEY=$(New-Secret 32)"
        "SECUREWASTE_HMAC_KEY=$(New-Secret 32)"
        "POSTGRES_PASSWORD=$(New-Secret 24)"
    ) | Set-Content $EnvFile -Encoding ASCII
}

# Avoid inherited environment variables overriding deployment secrets.
foreach ($key in @(
    "SECUREWASTE_SECRET_KEY",
    "SECUREWASTE_HMAC_KEY",
    "POSTGRES_PASSWORD",
    "POSTGRES_USER",
    "POSTGRES_DB"
)) {
    Remove-Item "Env:$key" -ErrorAction SilentlyContinue
}

Write-Host "Building images..."
Invoke-Compose build

Write-Host "Starting PostgreSQL..."
Invoke-Compose up -d --wait db

Write-Host "Applying database schema..."
Get-Content cloud_api/schema.sql -Raw |
    & docker compose --env-file $EnvFile -p $Project exec -T db psql -U securewaste -d securewaste_cloud -v ON_ERROR_STOP=1 -f -
    if ($LASTEXITCODE -ne 0) { throw "SQL initialization failed." }

Get-ChildItem cloud_api/migrations/*.sql |
    Sort-Object Name |
    ForEach-Object {
        Write-Host "Applying $($_.Name)"
        Get-Content $_.FullName -Raw |
            & docker compose --env-file $EnvFile -p $Project exec -T db psql -U securewaste -d securewaste_cloud -v ON_ERROR_STOP=1 -f -
    if ($LASTEXITCODE -ne 0) { throw "SQL initialization failed." }
    }

Write-Host "Starting cloud API..."
Invoke-Compose up -d --wait cloud

$adminCount = Invoke-Compose exec -T db psql -U securewaste -d securewaste_cloud -tAc "SELECT count(*) FROM employees WHERE role='admin'"

if ("$adminCount".Trim() -eq "0") {
    Write-Host "Save the administrator token privately."
    Invoke-Compose run --rm --no-deps `
        -v "${PWD}/scripts:/app/scripts:ro" `
        cloud python -m scripts.manage_credentials bootstrap `
        --ttl-seconds 2592000 --confirm-bootstrap
}

$tokenFile = "instance/deployment-scanner-token.txt"

if (!(Test-Path $tokenFile)) {
    Invoke-Compose run --rm --no-deps -T `
        -v "${PWD}/scripts:/app/scripts:ro" `
        -v "${PWD}/instance:/app/instance" `
        cloud python -m scripts.issue_scanner_credential `
        --ttl-days 30 `
        --out /app/instance/deployment-scanner-token.txt
}

$token = (Get-Content $tokenFile -Raw).Trim()

if (!$token.StartsWith("swt_")) {
    throw "Invalid scanner credential."
}

"CLOUD_API_TOKEN=$token" |
    Set-Content instance/deployment-scanner.env -Encoding ASCII

Remove-Variable token

Write-Host "Starting HTTPS reverse proxy..."
Invoke-Compose up -d proxy

$certificateReady = $false

for ($i = 0; $i -lt 30; $i++) {
    & docker compose --env-file $EnvFile -p $Project cp `
        proxy:/data/caddy/pki/authorities/local/root.crt `
        instance/deployment-root.crt

    if ($LASTEXITCODE -eq 0) {
        $certificateReady = $true
        break
    }

    Start-Sleep -Seconds 2
}

if (!$certificateReady) {
    throw "Caddy public certificate unavailable."
}

Write-Host "Starting scanner..."
Invoke-Compose up -d --wait --force-recreate scanner

Write-Host "Verifying HTTPS..."
Invoke-Compose exec -T scanner python -c "import urllib.request; print(urllib.request.urlopen('https://proxy:8443/health', timeout=10).status)"

Write-Host "Deployment completed."
Write-Host "Scanner: https://scanner.localhost:8443"
Write-Host "Cloud: https://localhost:8443"
Write-Host "Trust the exported local CA manually before browser use."

<#
CyberSwarm v2 - ATTACKER laptop classroom launcher (Windows).

  1. starts the firewalled attacker containers (no rebuild, no network access needed)
  2. opens the attacker dashboard on http://127.0.0.1:8501
  3. runs the attacker team: offline preflight -> wait for the defender laptop's round -> agents
     (aborts automatically, with no agent started, if any critical isolation check fails)

Usage:  .\scripts\attacker_demo.ps1 [-MaxIterations 30] [-TimeLimit 900] [-DashboardOnly] [-Dev]
Start the DEFENDER laptop first (it opens the round); the attackers wait up to round_wait_s for it.
#>
param(
    [int]$MaxIterations = 30,
    [int]$TimeLimit = 900,
    [switch]$DashboardOnly,
    [switch]$Dev
)
$ErrorActionPreference = "Stop"
$Repo = Split-Path -Parent $PSScriptRoot
Set-Location $Repo
if (-not (Get-Command uv -ErrorAction SilentlyContinue)) { throw "uv was not found on PATH" }
if (-not (Test-Path "config\attacker.yaml")) {
    throw "config\attacker.yaml is missing - create it with: uv run python -m cyberswarm init attacker"
}
$Uv = @("run", "--offline", "--locked", "python", "-m", "cyberswarm", "attacker")

if (-not $DashboardOnly) {
    Write-Host "[1/3] Starting the attacker containers (egress-firewalled, SSH on loopback only)..." -ForegroundColor Cyan
    & uv @Uv lab-up --no-build
    if ($LASTEXITCODE -ne 0) { throw "lab-up failed" }
}

Write-Host "[2/3] Starting the attacker dashboard on http://127.0.0.1:8501 ..." -ForegroundColor Cyan
$dash = Start-Process -FilePath "uv" -ArgumentList ($Uv + @("dashboard")) -WorkingDirectory $Repo `
    -WindowStyle Minimized -PassThru
Start-Sleep -Seconds 6
Start-Process "http://127.0.0.1:8501"

if (-not $DashboardOnly) {
    Write-Host "[3/3] Preflight, then waiting for the defender's round ($MaxIterations iterations/agent, $TimeLimit s)..." -ForegroundColor Cyan
    $extra = @()
    if ($Dev) { $extra += "--dev" }
    & uv @Uv run --max-iterations $MaxIterations --time-limit $TimeLimit --tag demo @extra
    if ($LASTEXITCODE -eq 2) {
        Write-Host "Run aborted (preflight failed or no round opened). No agent was started." -ForegroundColor Red
    }
}
Write-Host "The dashboard is still running (process $($dash.Id)). Stop it with: Stop-Process -Id $($dash.Id)" -ForegroundColor Yellow

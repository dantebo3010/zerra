# Installs Zerra to ~\.zerra (or $env:ZERRA_DIR) and starts it with Docker Compose.
#Requires -Version 5.1
$ErrorActionPreference = "Stop"

$repository = "https://github.com/sjsreehari/zerra"
$folder = if ($env:ZERRA_DIR) { $env:ZERRA_DIR } else { Join-Path $HOME ".zerra" }

function Invoke-Checked([string]$Problem, [scriptblock]$Command) {
    & $Command
    if ($LASTEXITCODE -ne 0) { throw $Problem }
}

if (-not (Get-Command git -ErrorAction SilentlyContinue)) { throw "Git is not installed. See https://git-scm.com/downloads" }
if (-not (Get-Command docker -ErrorAction SilentlyContinue)) { throw "Docker is not installed. See https://docs.docker.com/get-docker/" }
Invoke-Checked "Docker is not running. Start Docker Desktop and run this again." { docker info --format "Docker {{.ServerVersion}}" }

if (Test-Path (Join-Path $folder ".git")) {
    Write-Host "Updating $folder"
    Invoke-Checked "Could not update $folder" { git -C $folder pull --ff-only }
} else {
    Write-Host "Installing to $folder"
    Invoke-Checked "Could not download Zerra" { git clone --depth 1 $repository $folder }
}

Push-Location $folder
try {
    if (-not (Test-Path .env)) { Copy-Item .env.example .env }
    Invoke-Checked "Zerra did not start. Run: docker compose logs" { docker compose up --detach --build --wait --remove-orphans }
    if (Get-Command npm -ErrorAction SilentlyContinue) {
        Push-Location cli
        try {
            Invoke-Checked "Could not install the CLI" { npm ci --silent }
            Invoke-Checked "Could not build the CLI" { npm run --silent build }
        } finally { Pop-Location }
        Write-Host "Command line: node $folder\cli\dist\index.js --help"
    }
} finally { Pop-Location }
Write-Host "Dashboard:    http://localhost:3000/dashboard"
Write-Host "Settings:     $folder\.env"
Write-Host "Stop:         docker compose --file $folder\compose.yaml stop"

Write-Host "Starting CyberSentinel GRC Controlled Lab + Platform..." -ForegroundColor Cyan
pip install -r requirements.txt

if (Test-Path "frontend/package.json") {
  if (-not (Test-Path "frontend/dist/index.html")) {
    Write-Host "Building React + Tailwind frontend..." -ForegroundColor Yellow
    Push-Location frontend
    pnpm install
    pnpm run build
    Pop-Location
  }
}

Write-Host "Starting Intentionally Vulnerable Local Lab Target on http://127.0.0.1:8099 ..." -ForegroundColor Green
$vulnJob = Start-Process python -ArgumentList "-m uvicorn lab.vuln_demo_app:vuln_app --host 127.0.0.1 --port 8099" -PassThru -WindowStyle Hidden

Start-Sleep -Seconds 2
Start-Process "http://127.0.0.1:8000"
Write-Host "Launching CyberSentinel GRC Platform at http://127.0.0.1:8000 ..." -ForegroundColor Magenta
try {
  python -m uvicorn backend.app:app --host 127.0.0.1 --port 8000
} finally {
  if ($vulnJob -and -not $vulnJob.HasExited) {
    Stop-Process -Id $vulnJob.Id -Force -ErrorAction SilentlyContinue
  }
}

# Sovereign Hub Production Environment Setup
Write-Host "Initializing Sovereign Hub Institutional Environment..." -ForegroundColor Gold

# 1. Ensure Python is in path
if (!(Get-Command python -ErrorAction SilentlyContinue)) {
    Write-Error "Python not found. Please install Python 3.10+ to run the Sovereign Hub backend."
    exit
}

# 2. Set Production Environment Variables
$env:RAILWAY_ENVIRONMENT = "production"
$env:DATABASE_URL = "sqlite:///./sovereign_hub_prod.db"
$env:PORT = "8000"

# 3. Install production dependencies
Write-Host "Installing Institutional Dependencies..." -ForegroundColor Gray
pip install fastapi uvicorn stripe python-dotenv

Write-Host "Sovereign Hub Environment Ready." -ForegroundColor Gold

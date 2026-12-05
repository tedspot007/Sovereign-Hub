#!/bin/bash
# Sovereign Hub Production Launcher

echo "🚀 Initializing Sovereign Hub Launch Sequence..."

# 1. Environment Check
if [ ! -f .env ]; then
    echo "❌ ERROR: .env file missing. Deployment halted."
    exit 1
fi

# 2. Load Environment
export $(grep -v '^#' .env | xargs)

# 3. Ensure Data Directory exists
mkdir -p "$SOVEREIGN_DATA_DIR"

# 4. Start Backend in background
echo "📡 Launching Sovereign Backend (FastAPI)..."
# Using nohup to keep it running after shell closes
nohup uvicorn backend.api.app:app --host 127.0.0.1 --port 8700 > sovereign_backend.log 2>&1 &

# 5. Verification loop
echo "⏳ Waiting for Backend to stabilize..."
MAX_RETRIES=10
COUNT=0
until curl -s http://127.0.0.1:8700/api/system/status > /dev/null; do
    echo -n "."
    sleep 1
    ((COUNT++))
    if [ $COUNT -ge $MAX_RETRIES ]; then
        echo "\n❌ ERROR: Backend failed to start. Check sovereign_backend.log"
        exit 1
    fi
done

echo "\n✅ Backend Online."

# 6. Launch Command Center
echo "🖥️ Opening Tactical HUD..."
# Works on Windows (start), Mac (open), Linux (xdg-open)
if [[ "$OSTYPE" == "msys" || "$OSTYPE" == "cygwin" || "$OSTYPE" == "win32" ]]; then
    start "C:\Users\Owner\Downloads\command-center.html"
elif [[ "$OSTYPE" == "darwin"* ]]; then
    open "C:\Users\Owner\Downloads\command-center.html"
else
    xdg-open "C:\Users\Owner\Downloads\command-center.html"
fi

echo "🛡️ Sovereign Hub is now LIVE."
echo "Access the HUD to establish L4 Mandates."

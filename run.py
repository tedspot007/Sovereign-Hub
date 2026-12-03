import os
import sys

# INSTITUTIONAL PATH LOCK: Resolve project root dynamically
# This eliminates "ModuleNotFoundError" across all environments (Local, Railway, Vercel)
current_dir = os.path.dirname(os.path.abspath(__file__))
project_root = os.path.abspath(os.path.join(current_dir, "."))
if project_root not in sys.path:
    sys.path.insert(0, project_root)

import uvicorn
from backend.main import app

if __name__ == "__main__":
    # DYNAMIC PORT BINDING: Use the PORT provided by Railway/Cloud or default to 8000
    # This is the critical fix for "Application failed to respond" crashes
    port = int(os.environ.get("PORT", 8000))
    print(f"Sovereign Hub starting on port {port}...")
    uvicorn.run(app, host="0.0.0.0", port=port)

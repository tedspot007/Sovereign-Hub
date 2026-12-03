import os
import sys
import uvicorn

# Force the current directory into the path
sys.path.append(os.path.dirname(os.path.abspath(__file__)))
# Also add the parent directory in case it's run from /backend
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")))

try:
    from backend.main import app
except ImportError:
    try:
        from main import app
    except ImportError:
        print("CRITICAL ERROR: Could not find the app. Checking directory...")
        print(f"Current dir: {os.getcwd()}")
        print(f"Files here: {os.listdir('.')}")
        sys.exit(1)

if __name__ == "__main__":
    # Railway and other cloud providers inject a PORT environment variable
    # We MUST use this port or the health check will fail
    port = int(os.environ.get("PORT", 8000))
    print(f"Sovereign Hub starting on port {port}...")
    uvicorn.run(app, host="0.0.0.0", port=port)

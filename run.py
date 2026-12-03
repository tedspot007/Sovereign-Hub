import os
import sys
import uvicorn

# Ensure the project root is in the python path
project_root = os.path.dirname(os.path.abspath(__file__))
if project_root not in sys.path:
    sys.path.insert(0, project_root)

try:
    # We import from backend.main because main.py is inside the backend folder
    from backend.main import app
except ImportError as e:
    print(f"IMPORT ERROR: {e}")
    print(f"Attempting fallback import...")
    try:
        # Fallback for different directory structures
        sys.path.append(os.path.join(project_root, "backend"))
        from main import app
    except ImportError:
        print("CRITICAL ERROR: Could not locate 'app' in backend.main or main.py")
        print(f"Current working directory: {os.getcwd()}")
        print(f"Directory contents: {os.listdir('.')}")
        sys.exit(1)

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 8000))
    print(f"Sovereign Hub starting on port {port}...")
    # Using the app object directly
    uvicorn.run(app, host="0.0.0.0", port=port)

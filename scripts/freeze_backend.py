import os
import subprocess
import shutil
from pathlib import Path

def freeze():
    print("🚀 Starting Sovereign Backend Freeze Process...")

    # 1. Ensure we are in the root directory
    root_dir = Path(__file__).parent.parent.absolute()
    backend_dir = root_dir / "backend"
    dist_dir = root_dir / "dist"
    build_dir = root_dir / "build"

    # 2. Clean previous builds
    for d in [dist_dir, build_dir]:
        if d.exists():
            print(f"Cleaning {d}...")
            shutil.rmtree(d)

    # 3. Define the PyInstaller command
    # --onefile: Single executable
    # --noconsole: No terminal window on launch
    # --add-data: Include the UI folder
    # --name: The final binary name

    # For Windows, the separator is ';' for --add-data
    ui_source = root_dir / "ui"
    ui_dest = "ui"
    add_data = f"{ui_source};{ui_dest}"

    cmd = [
        "pyinstaller",
        "--onefile",
        "--noconsole",
        f"--add-data={add_data}",
        "--name=sovereign_backend",
        str(backend_dir / "run.py")
    ]

    print(f"Executing: {' '.join(cmd)}")

    try:
        subprocess.run(cmd, check=True)
        print("\n✅ Backend frozen successfully!")

        # 4. Move binary to backend folder for Electron's dev-mode convenience
        binary_path = dist_dir / "sovereign_backend.exe"
        final_destination = backend_dir / "sovereign_backend.exe"

        if binary_path.exists():
            shutil.copy(binary_path, final_destination)
            print(f"📦 Binary mirrored to: {final_destination}")

    except subprocess.CalledProcessError as e:
        print(f"❌ Freeze failed: {e}")
    except Exception as e:
        print(f"❌ Unexpected error: {e}")

if __name__ == "__main__":
    freeze()

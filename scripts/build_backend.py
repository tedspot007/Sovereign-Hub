import PyInstaller.__main__
import os
import sys
import shutil

def build():
    print("🚀 Freezing Sovereign Backend into production binary...")

    # Ensure build and dist folders are clean for a deterministic build
    for folder in ['build', 'dist']:
        if os.path.exists(folder):
            shutil.rmtree(folder)

    # We use the .spec file for a hardened build.
    # This ensures that all 'datas' (UI and Backend) are bundled correctly.
    PyInstaller.__main__.run([
        'Sovereign-Hub/sovereign_backend.spec',
        '--clean',
        '--noconsole'
    ])

    print("✅ Backend frozen successfully: dist/sovereign_backend.exe")

if __name__ == "__main__":
    build()

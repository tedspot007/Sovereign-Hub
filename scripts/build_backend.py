import PyInstaller.__main__
import os
import sys

def build():
    print("🚀 Freezing Sovereign Backend into production binary...")
    PyInstaller.__main__.run([
        'backend/main.py',
        '--onefile',
        '--name=sovereign_backend',
        '--noconsole',
        '--clean',
        '--workpath=build_temp',
        '--distpath=dist/backend'
    ])
    print("✅ Backend frozen successfully: dist/backend/sovereign_backend.exe")

if __name__ == "__main__":
    build()

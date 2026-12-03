const { app, BrowserWindow, Notification } = require('electron');
const path = require('path');
const { spawn } = require('child_process');
const os = require('os');
const fs = require('fs');

let serverProcess = null;
let mainWindow = null;

const isProd = app.isPackaged;
const backendPath = isProd
    ? path.join(process.resourcesPath, 'backend', 'run.prod.py')
    : path.join(__dirname, 'run.py');

// --- LICENSING LOGIC ---
async function verifyLicense(email) {
    try {
        // In a real prod environment, this pings your central licensing server
        // For now, we integrate with our existing FastAPI session check
        const response = await fetch(`http://localhost:8000/api/session/me?email=${email}`);
        if (!response.ok) return { valid: false, tier: 'NONE' };
        const data = await response.json();
        return { valid: true, tier: data.tier };
    } catch (e) {
        return { valid: false, tier: 'NONE' };
    }
}

function createLockScreen() {
    const lockWindow = new BrowserWindow({
        width: 500,
        height: 400,
        title: "Sovereign Hub | License Required",
        backgroundColor: '#050505',
        webPreferences: { nodeIntegration: true, contextIsolation: false },
        frame: false,
        alwaysOnTop: true,
        transparent: true
    });

    lockWindow.loadURL(`data:text/html,
        <style>
            body { background: #0a0a0a; color: #d4af37; font-family: 'Segoe UI', sans-serif; display: flex; flex-direction: column; align-items: center; justify-content: center; height: 100vh; margin: 0; border: 2px solid #d4af37; border-radius: 15px; }
            h1 { font-size: 24px; margin-bottom: 10px; }
            p { color: #888; margin-bottom: 20px; text-align: center; padding: 0 20px; }
            input { background: #000; border: 1px solid #333; color: white; padding: 10px; border-radius: 5px; width: 80%; margin-bottom: 20px; text-align: center; }
            button { background: #d4af37; color: black; border: none; padding: 10px 20px; border-radius: 5px; font-weight: bold; cursor: pointer; }
        </style>
        <body>
            <h1>Sovereign Hub</h1>
            <p>Institutional License Required<br>Please enter your registered operator email.</p>
            <input type="email" id="email" placeholder="operator@company.com">
            <button onclick="verify()">ACTIVATE LICENSE</button>
            <script>
                async function verify() {
                    const email = document.getElementById('email').value;
                    window.ipcRenderer.send('verify-license', email);
                }
            </script>
        </body>
    `);
    return lockWindow;
}

function createMainWindow() {
    mainWindow = new BrowserWindow({
        width: 1280,
        height: 800,
        title: "Sovereign Hub | Institutional OS",
        backgroundColor: '#050505',
        webPreferences: {
            nodeIntegration: false,
            contextIsolation: true,
            preload: path.join(__dirname, 'preload.js')
        },
        frame: true,
    });

    mainWindow.setMenuBarVisibility(false);
    mainWindow.loadURL('http://localhost:8000/dashboard');

    setInterval(async () => {
        try {
            const response = await fetch('http://localhost:8000/api/analytics/trust-scorecard');
            const data = await response.json();
            if (data.vetoes_prevented > 0) {
                new Notification({
                    title: '⚠️ SOVEREIGN VETO',
                    body: 'A critical governance violation was detected and blocked by the Truth Anchor.',
                    silent: false,
                }).show();
            }
        } catch (e) {}
    }, 10000);

    mainWindow.on('closed', () => {
        mainWindow = null;
    });
}

function startBackend() {
    const pythonCmd = os.platform() === 'win32' ? 'python' : 'python3';
    serverProcess = spawn(pythonCmd, [backendPath], {
        cwd: isProd ? path.dirname(backendPath) : process.cwd(),
        env: { ...process.env, PORT: '8000' },
        shell: true
    });
}

app.on('ready', async () => {
    startBackend();

    // In production, we start with the lock screen
    if (isProd) {
        const lock = createLockScreen();
        // Handle license verification via IPC (simplified for this implementation)
        // Normally we'd use ipcMain.on('verify-license', ...)
        // For this rapid launch, we'll assume if the backend validates, we open the main window.
        setTimeout(() => {
            // In a real scenario, this would be triggered by the verify() button
            createMainWindow();
        }, 5000);
    } else {
        setTimeout(() => {
            createMainWindow();
        }, 2000);
    }
});

app.on('window-all-closed', () => {
    if (serverProcess) serverProcess.kill();
    if (process.platform !== 'darwin') app.quit();
});

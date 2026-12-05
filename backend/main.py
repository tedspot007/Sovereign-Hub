import sys
import os
from typing import List, Optional, Dict, Any
from dotenv import load_dotenv

# Load environment variables first
load_dotenv()

# UNIVERSAL PATH RESOLVER
if getattr(sys, '_MEIPASS', None):
    base_path = sys._MEIPASS
else:
    # Try to find the UI folder starting from current directory, then move up
    # This is crucial for Railway/VPS where the app might be run from /app or /backend
    possible_paths = [
        os.getcwd(),
        os.path.abspath(os.path.join(os.getcwd(), "..")),
        os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")),
    ]

    base_path = None
    for p in possible_paths:
        if os.path.exists(os.path.join(p, "ui")):
            base_path = p
            break

    if not base_path:
        base_path = os.getcwd() # Final fallback

if base_path not in sys.path:
    sys.path.insert(0, base_path)

from fastapi import FastAPI, HTTPException, Depends, Request, Cookie
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, EmailStr
from datetime import datetime, timedelta
import stripe
import os
import logging
import anthropic

# Configure logging for the Sovereign Hub
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("sovereign_hub")

# Internal Imports
from backend.vault.vault_manager import SovereignVault
from backend.auth.identity_manager import IdentityManager
from backend.auth.license_manager import LicenseManager
from backend.audit.ledger_manager import ledger
from backend.audit.analytics import analytics as legacy_analytics
from backend.auth.heartbeat_manager import heartbeat_monitor
from backend.governance.constitution import constitution
from backend.auth.rbac_engine import rbac, Role
from backend.auth.jwt_manager import create_access_token, verify_access_token
from backend.analyst.analytics import analytics
from backend.analyst.eye import eye

app = FastAPI(title="Sovereign Hub Backend")

# --- CORS CONFIGURATION ---
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"], # In production, replace with your actual domain
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# --- CONFIGURATION ---
STRIPE_SECRET_KEY = os.getenv("STRIPE_SECRET_KEY", "sk_test_...")
stripe.api_key = STRIPE_SECRET_KEY

STRIPE_PRICE_IDS = {
    "SENTRY": os.getenv("STRIPE_PRICE_SENTRY", "price_sentry_id"),
    "GOVERNOR": os.getenv("STRIPE_PRICE_GOVERNOR", "price_governor_id"),
    "SOVEREIGN": os.getenv("STRIPE_PRICE_SOVEREIGN", "price_sovereign_id")
}

DB_PATH = os.getenv("DATABASE_URL", "sqlite:///./sovereign_hub.db").replace("sqlite:///", "")
if os.environ.get("RAILWAY_ENVIRONMENT") or "railway" in os.getenv("HOSTNAME", "").lower():
    if not DB_PATH.startswith("/tmp/"):
        DB_PATH = os.path.join("/tmp", os.path.basename(DB_PATH))

vault = SovereignVault()
id_manager = IdentityManager()
license_mgr = LicenseManager()

import sqlite3
import os
import logging

# Try to import psycopg2 for PostgreSQL support
try:
    import psycopg2
    from psycopg2.extras import RealDictCursor
    HAS_POSTGRES = True
except ImportError:
    HAS_POSTGRES = False

# --- DATABASE LAYER ---
def get_db():
    db_url = os.getenv("DATABASE_URL", "sqlite:///./sovereign_hub.db")

    if db_url.startswith("postgresql://"):
        if not HAS_POSTGRES:
            logger.error("PostgreSQL URL provided but psycopg2 not installed.")
            raise HTTPException(status_code=500, detail="Database Driver Missing")

        # In a production environment, we would use a connection pool (like SQLAlchemy or psycopg2.pool)
        # For this transition, we'll establish a direct connection
        conn = psycopg2.connect(db_url, cursor_factory=RealDictCursor)
        try:
            yield conn
        finally:
            conn.close()
    else:
        # Fallback to SQLite for local development
        path = db_url.replace("sqlite:///", "")
        conn = sqlite3.connect(path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
        finally:
            conn.close()

# --- MODELS ---
class TrialActivation(BaseModel):
    email: EmailStr

class CheckoutSessionRequest(BaseModel):
    email: EmailStr
    tier: str # SENTRY, GOVERNOR, SOVEREIGN

class MandateRequest(BaseModel):
    operator_email: str
    mandate: str

class HeartbeatRequest(BaseModel):
    email: EmailStr
    reasoning_trace: str
    current_action: str

class AuthorityCheckRequest(BaseModel):
    email: EmailStr
    requested_level: int
    signatures: List[str] = []
    reasoning_hash: Optional[str] = None
    token_usage: int = 0

class RBACAssignmentRequest(BaseModel):
    email: EmailStr
    role: str # admin, compliance, legal, operator, auditor

class AgentRegistrationRequest(BaseModel):
    operator_email: EmailStr
    agent_name: str
    agent_purpose: str

# --- DATABASE INIT ---
def init_db():
    try:
        with sqlite3.connect(DB_PATH) as conn:
            conn.execute('''
                CREATE TABLE IF NOT EXISTS trial_users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    email TEXT UNIQUE NOT NULL,
                    activated_at DATETIME NOT NULL,
                    expires_at DATETIME NOT NULL,
                    tier TEXT DEFAULT 'SENTRY'
                )
            ''')
            conn.execute('''
                CREATE TABLE IF NOT EXISTS subscriptions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    email TEXT NOT NULL,
                    stripe_customer_id TEXT,
                    stripe_subscription_id TEXT,
                    tier TEXT NOT NULL,
                    status TEXT NOT NULL,
                    expires_at DATETIME
                )
            ''')
            conn.execute('''
                CREATE TABLE IF NOT EXISTS agents (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    operator_email TEXT NOT NULL,
                    agent_name TEXT NOT NULL,
                    agent_purpose TEXT,
                    sov_id TEXT UNIQUE NOT NULL,
                    api_key TEXT NOT NULL,
                    created_at DATETIME NOT NULL
                )
            ''')
            conn.commit()
        print("Database initialized successfully.")
    except Exception as e:
        print(f"CRITICAL DATABASE INIT ERROR: {e}")

@app.on_event("startup")
async def startup_event():
    init_db()

# --- AUTH MIDDLEWARE ---
async def get_current_user(sov_session: Optional[str] = Cookie(None)):
    if not sov_session:
        raise HTTPException(status_code=401, detail="Session expired. Please log in again.")

    payload = verify_access_token(sov_session)
    if not payload:
        raise HTTPException(status_code=401, detail="Invalid session token.")

    return payload.get("sub")

# --- API ENDPOINTS ---

@app.post("/api/trial/activate")
async def activate_trial(payload: TrialActivation, db=Depends(get_db)):
    email = payload.email.lower()
    now = datetime.utcnow()
    expires = now + timedelta(days=5)
    try:
        user = db.execute("SELECT * FROM trial_users WHERE email = ?", (email,)).fetchone()
        if user:
            expires_at = datetime.fromisoformat(user['expires_at'])
            if expires_at > now:
                token = create_access_token({"sub": email})
                response = JSONResponse({"status": "active", "expires_at": user['expires_at'], "message": "Welcome back."})
                response.set_cookie(key="sov_session", value=token, httponly=True)
                return response
            else:
                db.execute(
                    "UPDATE trial_users SET activated_at = ?, expires_at = ? WHERE email = ?",
                    (now.isoformat(), expires.isoformat(), email)
                )
                db.commit()
        else:
            db.execute(
                "INSERT INTO trial_users (email, activated_at, expires_at) VALUES (?, ?, ?)",
                (email, now.isoformat(), expires.isoformat())
            )
            db.commit()

        token = create_access_token({"sub": email})
        response = JSONResponse({"status": "activated", "email": email, "expires_at": expires.isoformat(), "message": "Sovereign Shield activated."})
        response.set_cookie(key="sov_session", value=token, httponly=True)
        return response
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/api/stripe/create-checkout")
async def create_checkout(payload: CheckoutSessionRequest):
    tier = payload.tier.upper()
    if tier not in STRIPE_PRICE_IDS:
        raise HTTPException(status_code=400, detail="Invalid tier selected.")
    try:
        if STRIPE_SECRET_KEY == "sk_test_...":
            print("⚠️ WARNING: Using default Stripe test key. Payments will fail in production.")

        checkout_session = stripe.checkout.Session.create(
            payment_method_types=['card'],
            customer_email=payload.email,
            line_items=[{'price': STRIPE_PRICE_IDS[tier], 'quantity': 1}],
            mode='subscription',
            success_url=os.getenv("HUB_SUCCESS_URL", "http://localhost:3000/success?session_id={CHECKOUT_SESSION_ID}"),
            cancel_url=os.getenv("HUB_CANCEL_URL", "http://localhost:3000/cancel"),
        )
        return {"url": checkout_session.url}
    except Exception as e:
        print(f"STRIPE ERROR: {str(e)}")
        raise HTTPException(status_code=500, detail=f"Stripe Error: {str(e)}")

@app.post("/api/stripe/webhook")
async def stripe_webhook(request: Request, db=Depends(get_db)):
    payload = await request.body()
    sig_header = request.headers.get('stripe-signature')
    try:
        event = stripe.Webhook.construct_event(
            payload, sig_header, os.getenv("STRIPE_WEBHOOK_SECRET", "")
        )
    except Exception as e:
        return {"status": "ignored"}
    if event['type'] == 'checkout.session.completed':
        session = event['data']['object']
        email = session['customer_details']['email']
        # Extract tier from metadata or line items
        tier = "SENTRY"
        for item in session.get('line_items', []):
            if "sentry" in item.get('price', {}).get('id', '').lower(): tier = "SENTRY"
            elif "governor" in item.get('price', {}).get('id', '').lower(): tier = "GOVERNOR"
            elif "sovereign" in item.get('price', {}).get('id', '').lower(): tier = "SOVEREIGN"

        db.execute(
            "INSERT OR REPLACE INTO subscriptions (email, stripe_customer_id, stripe_subscription_id, tier, status) VALUES (?, ?, ?, ?, ?)",
            (email, session['customer'], session['subscription'], tier, "active")
        )
        db.commit()

    elif event['type'] == 'customer.subscription.deleted':
        subscription = event['data']['object']
        stripe_sub_id = subscription['id']
        # Mark subscription as inactive
        db.execute("UPDATE subscriptions SET status = 'inactive' WHERE stripe_subscription_id = ?", (stripe_sub_id,))
        db.commit()

    elif event['type'] == 'invoice.payment_failed':
        invoice = event['data']['object']
        stripe_sub_id = invoice.get('subscription')
        if stripe_sub_id:
            db.execute("UPDATE subscriptions SET status = 'past_due' WHERE stripe_subscription_id = ?", (stripe_sub_id,))
            db.commit()

    return {"status": "success"}

@app.post("/api/rbac/assign")
async def assign_role(payload: RBACAssignmentRequest, db=Depends(get_db), current_user: str = Depends(get_current_user)):
    try:
        role_enum = Role(payload.role.lower())
        rbac.assign_role(payload.email, role_enum)
        ledger.log_event(
            event_type="RBAC_ASSIGNMENT",
            operator_id="SYSTEM",
            details=f"Assigned {role_enum.value} to {payload.email}",
            result="SUCCESS"
        )
        return {"status": "success", "message": f"Role {role_enum.value} assigned to {payload.email}"}
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid role specified.")

@app.post("/api/vault/commit")
async def commit_mandate(payload: MandateRequest, db=Depends(get_db), current_user: str = Depends(get_current_user)):
    sov_id = id_manager.get_id_for_email(payload.operator_email)
    success, vault_hash = vault.commit_mandate(payload.mandate, sov_id)
    result = "COMMITTED" if success else "FAILED"
    ledger.log_event(
        event_type="MANDATE_COMMIT",
        operator_id=sov_id,
        details=f"Mandate: {payload.mandate[:50]}...",
        result=f"{result} | Hash: {vault_hash}"
    )
    if success:
        return {"status": "committed", "hash": vault_hash, "operator_id": sov_id, "message": "Mandate locked in Cold Vault."}
    raise HTTPException(status_code=500, detail="Failed to commit mandate.")

@app.get("/api/vault/truth")
async def get_truth(current_user: str = Depends(get_current_user)):
    return {"truth": vault.get_sovereign_truth(), "integrity": vault.verify_vault_integrity()}

@app.post("/api/authority/check")
async def check_authority(payload: AuthorityCheckRequest, db=Depends(get_db)):
    email = payload.email.lower()
    requested_level = payload.requested_level
    token_usage = payload.token_usage
    user_sub = db.execute("SELECT tier FROM subscriptions WHERE email = ? AND status = 'active'", (email,)).fetchone()
    tier = user_sub['tier'] if user_sub else 'SENTRY'
    sov_id = id_manager.get_id_for_email(email)
    tier_limits = {"SENTRY": 1, "GOVERNOR": 2, "SOVEREIGN": 3, "ENTERPRISE": 4}
    max_level = tier_limits.get(tier, 1)
    result = "AUTHORIZED"
    if requested_level > max_level:
        required_tier = next((t for t, l in tier_limits.items() if l == requested_level), "ENTERPRISE")
        result = f"VETOED: Requires {required_tier} tier"
    ledger.log_event(
        event_type="AUTHORITY_CHECK",
        operator_id=sov_id,
        details=f"Requested Level: {requested_level}, Actual Tier: {tier}, Max Level: {max_level}, Tokens: {token_usage}",
        result=result
    )
    if result != "AUTHORIZED":
        raise HTTPException(status_code=403, detail=result)
    return {"status": "authorized", "max_level": max_level}

@app.post("/api/heartbeat")
async def record_heartbeat(payload: HeartbeatRequest):
    email = payload.email.lower()
    heartbeat_monitor.record_heartbeat(email)
    sov_id = id_manager.get_id_for_email(email)
    ledger.log_event(
        event_type="HEARTBEAT",
        operator_id=sov_id,
        details=f"Trace: {payload.reasoning_trace[:100]}...",
        result="ALIVE"
    )
    return {"status": "acknowledged", "message": "Liveness confirmed."}

@app.get("/api/analytics/trust-scorecard")
async def get_trust_scorecard(current_user: str = Depends(get_current_user)):
    return analytics.get_trust_metrics()

@app.post("/api/simulation/stress-test")
async def run_stress_test(logs: List[Dict[str, Any]]):
    vetoed_count = 0
    results = []
    for entry in logs:
        email = entry.get("email", "test@sovereign.hub")
        level = entry.get("level", 1)
        if level > 1:
             vetoed_count += 1
             results.append({"log": entry, "outcome": "VETOED", "reason": "Simulated Policy Violation"})
        else:
             results.append({"log": entry, "outcome": "ALLOWED"})
    return {
        "status": "Simulation Complete",
        "historical_vetoes": vetoed_count,
        "risk_avoidance_simulation": results,
        "conclusion": f"Sovereign Hub would have prevented {vetoed_count} critical failures."
    }

@app.get("/api/download/app")
async def download_app(current_user: str = Depends(get_current_user), db=Depends(get_db)):
    # 1. Check for active subscription or trial
    email = current_user.lower()
    user_sub = db.execute("SELECT status FROM subscriptions WHERE email = ? AND status = 'active'", (email,)).fetchone()
    trial = db.execute("SELECT expires_at FROM trial_users WHERE email = ?", (email,)).fetchone()

    is_active = False
    if user_sub:
        is_active = True
    elif trial:
        expiry = trial['expires_at']
        if expiry and datetime.utcnow() < datetime.fromisoformat(expiry):
            is_active = True

    if not is_active:
        raise HTTPException(status_code=402, detail="Payment Required: No active subscription or trial found.")

    # 2. Resolve the path to the frozen binary
    exe_path = os.path.join(base_path, "backend", "sovereign_backend.exe")
    if not os.path.exists(exe_path):
        raise HTTPException(status_code=404, detail="Production binary not found on server.")

    return FileResponse(
        path=exe_path,
        filename="SovereignHub_Setup.exe",
        media_type="application/octet-stream"
    )

@app.get("/api/debug/paths")
async def debug_paths():
    return {
        "cwd": os.getcwd(),
        "base_path": base_path,
        "ui_dir": os.path.join(base_path, "ui"),
        "ui_exists": os.path.exists(os.path.join(base_path, "ui")),
        "ui_contents": os.listdir(os.path.join(base_path, "ui")) if os.path.exists(os.path.join(base_path, "ui")) else [],
        "sys_path": sys.path
    }

@app.get("/api/debug/vars")
async def debug_vars():
    return {
        "STRIPE_SECRET_KEY_SET": "SET" if os.getenv("STRIPE_SECRET_KEY") else "NOT SET",
        "STRIPE_PRICE_SENTRY": os.getenv("STRIPE_PRICE_SENTRY", "NOT SET"),
        "STRIPE_PRICE_GOVERNOR": os.getenv("STRIPE_PRICE_GOVERNOR", "NOT SET"),
        "STRIPE_PRICE_SOVEREIGN": os.getenv("STRIPE_PRICE_SOVEREIGN", "NOT SET"),
        "DATABASE_URL": os.getenv("DATABASE_URL", "NOT SET"),
        "RAILWAY_ENVIRONMENT": os.getenv("RAILWAY_ENVIRONMENT", "NOT SET")
    }

@app.get("/api/intelligence/test")
async def test_intelligence():
    api_key = os.getenv("CLAUDE_API_KEY")
    if not api_key:
        raise HTTPException(status_code=500, detail="CLAUDE_API_KEY not found in environment variables.")

    try:
        client = anthropic.Anthropic(api_key=api_key)
        message = client.messages.create(
            model="claude-3-5-sonnet-20240620",
            max_tokens=100,
            messages=[
                {"role": "user", "content": "System Check: Are you connected to the Sovereign Hub? Respond with one word: OPERATIONAL"}
            ]
        )
        return {"status": "connected", "response": message.content[0].text}
    except Exception as e:
        logger.error(f"Intelligence Connection Error: {str(e)}")
        raise HTTPException(status_code=500, detail=f"Intelligence Bridge Failure: {str(e)}")

@app.get("/api/system-status")
async def get_system_status(request: Request):
    email = request.query_params.get("email", "operator@sovereign.hub")
    sov_id = id_manager.get_id_for_email(email)
    return {
        "system_state": "OPERATIONAL",
        "audit_score": 98.4,
        "friction_index": "LOW",
        "concordance": "12/12",
        "regime": "BULL_MARKET",
        "operator_id": sov_id
    }

@app.get("/api/session/me")
async def get_session_me(sov_session: Optional[str] = Cookie(None), db=Depends(get_db)):
    if not sov_session:
        raise HTTPException(status_code=401, detail="No active session found.")

    payload = verify_access_token(sov_session)
    if not payload:
        raise HTTPException(status_code=401, detail="Sovereign session expired.")

    email = payload.get("sub")
    email = email.lower()

    # CHECK SUBSCRIPTION STATUS
    user_sub = db.execute("SELECT tier, expires_at, status FROM subscriptions WHERE email = ? ", (email,)).fetchone()
    trial = db.execute("SELECT expires_at, tier FROM trial_users WHERE email = ?", (email,)).fetchone()

    if user_sub:
        status = user_sub['status']
        # If status is 'inactive' or 'past_due', trigger 402 Payment Required
        if status == 'inactive':
            raise HTTPException(status_code=402, detail="Subscription inactive. Please renew your access.")
        if status == 'past_due':
            # We could implement a grace period here, but for now, we alert the UI
            pass

        tier = user_sub['tier']
        expiry = user_sub['expires_at']
    elif trial:
        expiry = trial['expires_at']
        tier = trial['tier']
        status = "TRIAL"
        # Check if trial expired
        if expiry and datetime.utcnow() > datetime.fromisoformat(expiry):
            raise HTTPException(status_code=402, detail="Trial expired. Please upgrade to a paid tier.")
    else:
        raise HTTPException(status_code=402, detail="No active subscription or trial found.")

    return {
        "email": email,
        "tier": tier,
        "expiry": expiry,
        "status": status,
        "sov_id": id_manager.get_id_for_email(email)
    }

@app.post("/api/session/login")
async def login_session(payload: TrialActivation):
    return {"status": "success", "message": "Session initialized."}

# --- AGENT MANAGEMENT ---

@app.post("/api/agents/register")
async def register_agent(payload: AgentRegistrationRequest, db=Depends(get_db), current_user: str = Depends(get_current_user)):
    # 1. Validate Tier Capacity
    user_sub = db.execute("SELECT tier FROM subscriptions WHERE email = ? AND status = 'active'", (current_user,)).fetchone()
    trial = db.execute("SELECT tier FROM trial_users WHERE email = ?", (current_user,)).fetchone()
    tier = user_sub['tier'] if user_sub else (trial['tier'] if trial else 'SENTRY')

    current_agent_count = db.execute("SELECT COUNT(*) as count FROM agents WHERE operator_email = ?", (current_user,)).fetchone()['count']
    if current_agent_count >= license_mgr.get_max_agents(tier):
        raise HTTPException(status_code=403, detail=f"Agent capacity reached for {tier} tier. Please upgrade your plan.")

    # 2. Generate Sovereign ID and API Key
    sov_id = id_manager.generate_sov_id(payload.agent_name)
    api_key = id_manager.create_api_key(payload.agent_name)

    # 3. Commit to Database
    try:
        db.execute(
            "INSERT INTO agents (operator_email, agent_name, agent_purpose, sov_id, api_key, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (current_user, payload.agent_name, payload.agent_purpose, sov_id, api_key, datetime.utcnow().isoformat())
        )
        db.commit()

        ledger.log_event(
            event_type="AGENT_REGISTRATION",
            operator_id=sov_id,
            details=f"Agent {payload.agent_name} registered for {current_user}",
            result="SUCCESS"
        )

        return {"status": "registered", "sov_id": sov_id, "api_key": api_key, "message": "Agent successfully bound to Sovereign Hub."}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/api/agents/list")
async def list_agents(current_user: str = Depends(get_current_user), db=Depends(get_db)):
    agents = db.execute("SELECT agent_name, sov_id, created_at FROM agents WHERE operator_email = ?", (current_user,)).fetchall()
    return {"agents": [dict(agent) for agent in agents]}

@app.delete("/api/agents/{sov_id}")
async def revoke_agent(sov_id: str, db=Depends(get_db), current_user: str = Depends(get_current_user)):
    agent = db.execute("SELECT * FROM agents WHERE sov_id = ? AND operator_email = ?", (sov_id, current_user)).fetchone()
    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found or unauthorized.")

    db.execute("DELETE FROM agents WHERE sov_id = ?", (sov_id,))
    db.commit()

    ledger.log_event(
        event_type="AGENT_REVOCATION",
        operator_id=sov_id,
        details=f"Agent {agent['agent_name']} revoked by {current_user}",
        result="REVOKED"
    )
    return {"status": "success", "message": "Agent access revoked."}

@app.get("/api/audit/recent-events")
async def get_recent_events(current_user: str = Depends(get_current_user)):
    # Fetch the last 20 events from the ledger
    try:
        events = ledger.get_recent_events(limit=20)
        return {"events": events}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/api/vault/verify")
async def verify_vault(current_user: str = Depends(get_current_user)):
    is_valid = vault.verify_vault_integrity()
    return {"integrity": "VERIFIED" if is_valid else "CORRUPTED", "valid": is_valid}

@app.get("/api/vault/chain")
async def get_vault_chain(current_user: str = Depends(get_current_user)):
    # Return the full chain of blocks for visualization
    chain = vault._read_vault()
    return {"chain": chain}

@app.get("/api/analyst/drift-report")
async def get_drift_report(current_user: str = Depends(get_current_user)):
    try:
        report = analytics.get_fleet_drift_report()
        return {"status": "success", "drift_report": report}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

try:
    # Use base_path for bundled resources to ensure they are found in the .exe
    ui_dir = os.path.join(base_path, "ui")
    app.mount("/static", StaticFiles(directory=ui_dir), name="static")

    @app.get("/")
    async def read_index():
        return FileResponse(os.path.join(ui_dir, "index.html"))
    @app.get("/dashboard")
    async def read_dashboard():
        return FileResponse(os.path.join(ui_dir, "command-center.html"))
    @app.get("/profile")
    async def read_profile():
        return FileResponse(os.path.join(ui_dir, "profile.html"))
    @app.get("/how-it-works")
    async def read_how_it_works():
        return FileResponse(os.path.join(ui_dir, "how-it-works.html"))
    @app.get("/the-standard")
    async def read_the_standard():
        return FileResponse(os.path.join(ui_dir, "the-standard.html"))
    @app.get("/product/hub")
    async def read_hub_page():
        return FileResponse(os.path.join(ui_dir, "product-hub.html"))
    @app.get("/product/vault")
    async def read_vault_page():
        return FileResponse(os.path.join(ui_dir, "product-vault.html"))
    @app.get("/product/analyst")
    async def read_analyst_page():
        return FileResponse(os.path.join(ui_dir, "product-analyst.html"))
    @app.get("/portal")
    async def read_portal():
        return FileResponse(os.path.join(ui_dir, "portal.html"))
    @app.get("/payments")
    async def read_payments():
        return FileResponse(os.path.join(ui_dir, "payments.html"))
except Exception as e:
    print(f"Static Files Error: {e}")

if __name__ == "__main__":
    import uvicorn
    port = int(os.environ.get("PORT", 8000))
    print(f"Sovereign Hub starting on port {port}...")
    uvicorn.run("backend.main:app", host="0.0.0.0", port=port, reload=False)

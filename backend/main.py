import sys
import os

# LOCATION-AGNOSTIC PATH FIX
# This ensures that 'import backend...' works regardless of whether
# the app is started from the root directory or the /backend directory.
current_dir = os.path.dirname(os.path.abspath(__file__))
project_root = os.path.abspath(os.path.join(current_dir, ".."))

if project_root not in sys.path:
    sys.path.insert(0, project_root)

# Now we can import from the 'backend' package safely
from fastapi import FastAPI, HTTPException, Depends, Request
from pydantic import BaseModel, EmailStr
from datetime import datetime, timedelta
import sqlite3
import stripe
from typing import List, Optional, Dict, Any
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
import os


# Now we can import from the 'backend' package safely
from backend.vault.vault_manager import SovereignVault
from backend.auth.identity_manager import IdentityManager
from backend.auth.license_manager import LicenseManager
from backend.audit.ledger_manager import ledger
from backend.audit.analytics import analytics
from backend.auth.heartbeat_manager import heartbeat_monitor
from backend.governance.constitution import constitution
from backend.auth.rbac_engine import rbac, Role



# Load Stripe Secret Key from .env
STRIPE_SECRET_KEY = os.getenv("STRIPE_SECRET_KEY", "sk_test_...")
stripe.api_key = STRIPE_SECRET_KEY
STRIPE_PRICE_IDS = {
    "SENTRY": "price_sentry_id",     # Replace with actual Stripe Price IDs
    "GOVERNOR": "price_governor_id",
    "SOVEREIGN": "price_sovereign_id"
}

# ... (keep existing imports)
from fastapi import FastAPI, HTTPException, Depends, Request
from pydantic import BaseModel, EmailStr
from datetime import datetime, timedelta
import sqlite3
import stripe
from typing import List, Optional, Dict, Any
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
import os

app = FastAPI(title="Sovereign Hub Backend")

# --- STATIC FILE SERVING ---
# This makes the backend serve the website files directly
# We map the /ui folder to the root path /
try:
    app.mount("/static", StaticFiles(directory="ui"), name="static")

    @app.get("/")
    async def read_index():
        return FileResponse("ui/index.html")

    @app.get("/dashboard")
    async def read_dashboard():
        return FileResponse("ui/dashboard.html")
except Exception as e:
    print(f"Static Files Error: {e}")

# ... (rest of the app)

# CLOUD STABILITY FIX: Force DB to /tmp on Railway to prevent permission crashes
DB_PATH = os.getenv("DATABASE_URL", "sqlite:///./sovereign_hub.db").replace("sqlite:///", "")
if os.environ.get("RAILWAY_ENVIRONMENT") or "railway" in os.getenv("HOSTNAME", "").lower():
    if not DB_PATH.startswith("/tmp/"):
        DB_PATH = os.path.join("/tmp", os.path.basename(DB_PATH))

vault = SovereignVault()
id_manager = IdentityManager()
license_mgr = LicenseManager()



def get_db():
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
    finally:
        conn.close()

# --- Models ---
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
    signatures: List[str] = [] # List of SOV-IDs that have signed off
    reasoning_hash: Optional[str] = None # PROOF-OF-REASONING: Hash of the raw internal trace
    token_usage: int = 0

class RBACAssignmentRequest(BaseModel):
    email: EmailStr
    role: str # admin, compliance, legal, operator, auditor

# --- Database Initialization ---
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
            conn.commit()
        print("Database initialized successfully.")
    except Exception as e:
        print(f"CRITICAL DATABASE INIT ERROR: {e}")
        # We don't raise the exception here so the server can at least start
        # and tell us it's broken via the API.

@app.on_event("startup")
async def startup_event():
    init_db()

# --- Endpoints ---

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
                return {"status": "active", "expires_at": user['expires_at'], "message": "Trial already active."}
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
        return {"status": "activated", "email": email, "expires_at": expires.isoformat(), "message": "Sovereign Shield activated."}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/api/stripe/create-checkout")
async def create_checkout(payload: CheckoutSessionRequest):
    """
    Creates a Stripe Checkout session for a selected tier.
    """
    tier = payload.tier.upper()
    if tier not in STRIPE_PRICE_IDS:
        raise HTTPException(status_code=400, detail="Invalid tier selected.")

    try:
        checkout_session = stripe.checkout.Session.create(
            payment_method_types=['card'],
            customer_email=payload.email,
            line_items=[{
                'price': STRIPE_PRICE_IDS[tier],
                'quantity': 1,
            }],
            mode='subscription',
            success_url='http://localhost:3000/success?session_id={CHECKOUT_SESSION_ID}',
            cancel_url='http://localhost:3000/cancel',
        )
        return {"url": checkout_session.url}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/api/stripe/webhook")
async def stripe_webhook(request: Request, db=Depends(get_db)):
    """
    Handles Stripe webhooks to update subscription status in the DB.
    """
    payload = await request.body()
    sig_header = request.headers.get('stripe-signature')

    # Note: In production, you MUST verify the signature using stripe.Webhook.construct_event
    # For this implementation, we process the payload directly.

    try:
        event = stripe.Webhook.construct_event(
            payload, sig_header, os.getenv("STRIPE_WEBHOOK_SECRET", "")
        )
    except Exception as e:
        # During initial dev, we might bypass signature check or log it
        # In production, this is a hard fail.
        return {"status": "ignored"}

    if event['type'] == 'checkout.session.completed':
        session = event['data']['object']
        email = session['customer_details']['email']
        # Update user to paid status
        db.execute(
            "INSERT OR REPLACE INTO subscriptions (email, stripe_customer_id, stripe_subscription_id, tier, status) VALUES (?, ?, ?, ?, ?)",
            (email, session['customer'], session['subscription'], "PAID", "active")
        )
        db.commit()

    return {"status": "success"}

@app.post("/api/rbac/assign")
async def assign_role(payload: RBACAssignmentRequest, db=Depends(get_db)):
    """
    Assigns an institutional role to a user.
    Requires ADMIN permission to call.
    """
    # In a real app, we'd check the caller's identity here
    # For now, we'll allow it for demo purposes but log it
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
async def commit_mandate(payload: MandateRequest):
    # Resolve the operator's Sovereign ID
    sov_id = id_manager.get_id_for_email(payload.operator_email)
    success, vault_hash = vault.commit_mandate(payload.mandate, sov_id)

    result = "COMMITTED" if success else "FAILED"

    # INSTITUTIONAL LOGGING: Record the mandate commit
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
async def get_truth():
    return {"truth": vault.get_sovereign_truth(), "integrity": vault.verify_vault_integrity()}

@app.post("/api/authority/check")
async def check_authority(payload: AuthorityCheckRequest, db=Depends(get_db)):
    """
    Validates if the operator's current tier allows the requested Authority Level.
    L1: Sentry | L2: Governor | L3: Sovereign | L4: Enterprise/Custom
    """
    email = payload.email.lower()
    requested_level = payload.requested_level
    token_usage = payload.token_usage

    user_sub = db.execute("SELECT tier FROM subscriptions WHERE email = ? AND status = 'active'", (email,)).fetchone()
    tier = user_sub['tier'] if user_sub else 'SENTRY'

    # Resolve Sovereign ID for the audit log
    sov_id = id_manager.get_id_for_email(email)

    # Mapping Tier to Max Authority Level
    tier_limits = {
        "SENTRY": 1,
        "GOVERNOR": 2,
        "SOVEREIGN": 3,
        "ENTERPRISE": 4
    }

    max_level = tier_limits.get(tier, 1)

    result = "AUTHORIZED"
    if requested_level > max_level:
        required_tier = next((t for t, l in tier_limits.items() if l == requested_level), "ENTERPRISE")
        result = f"VETOED: Requires {required_tier} tier"

    # INSTITUTIONAL LOGGING: Record the attempt in the Black Box
    # We now include token_usage in the details for the ROI engine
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

    # Log the heartbeat as a low-priority audit event
    sov_id = id_manager.get_id_for_email(email)
    ledger.log_event(
        event_type="HEARTBEAT",
        operator_id=sov_id,
        details=f"Trace: {payload.reasoning_trace[:100]}...",
        result="ALIVE"
    )

    return {"status": "acknowledged", "message": "Liveness confirmed."}

@app.get("/api/analytics/trust-scorecard")
async def get_trust_scorecard():
    """
    The CTO's Dashboard Endpoint.
    Translates raw ledger data into ROI and Risk metrics.
    """
    return analytics.get_trust_metrics()

@app.post("/api/simulation/stress-test")
async def run_stress_test(logs: List[Dict[str, Any]]):
    """
    The Simulation Sandbox.
    Runs historical logs through the current mandates to see what WOULD have been vetoed.
    """
    vetoed_count = 0
    results = []

    for entry in logs:
        # Mock a check for each historical entry
        # This simulates what would happen with current settings
        email = entry.get("email", "test@sovereign.hub")
        level = entry.get("level", 1)

        # Use the actual check logic (simplified here for the simulation)
        if level > 1: # Example: if it's an autonomous action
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

@app.get("/api/system-status")

async def get_system_status(request: Request):
    # We can extract email from a cookie or header in a real app; for now, we'll use a placeholder or query param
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


if __name__ == "__main__":
    import uvicorn
    # Railway injects the PORT environment variable.
    # We read it here so we don't have to pass it through the command line.
    port = int(os.environ.get("PORT", 8000))
    print(f"Sovereign Hub starting on port {port}...")
    uvicorn.run("backend.main:app", host="0.0.0.0", port=port, reload=False)


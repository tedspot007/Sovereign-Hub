import sys
import os

# INSTITUTIONAL PATH FIX: Resolve project root dynamically
# This prevents "ModuleNotFoundError: No module named 'backend'" regardless of launch directory
current_dir = os.path.dirname(os.path.abspath(__file__))
project_root = os.path.abspath(os.path.join(current_dir, ".."))
if project_root not in sys.path:
    sys.path.insert(0, project_root)

from fastapi import FastAPI, HTTPException, Depends, Request
from pydantic import BaseModel, EmailStr
from datetime import datetime, timedelta
import sqlite3
import stripe

# Now we can import from the 'backend' package safely
from backend.vault.vault_manager import SovereignVault
from backend.auth.identity_manager import IdentityManager
from backend.auth.license_manager import LicenseManager



# Load Stripe Secret Key from .env
STRIPE_SECRET_KEY = os.getenv("STRIPE_SECRET_KEY", "sk_test_...")
stripe.api_key = STRIPE_SECRET_KEY
STRIPE_PRICE_IDS = {
    "SENTRY": "price_sentry_id",     # Replace with actual Stripe Price IDs
    "GOVERNOR": "price_governor_id",
    "SOVEREIGN": "price_sovereign_id"
}

app = FastAPI(title="Sovereign Hub Backend")

DB_PATH = os.getenv("DATABASE_URL", "sqlite:///./sovereign_hub.db").replace("sqlite:///", "")
# CLOUD STABILITY FIX: Force DB to /tmp on Railway to prevent permission crashes
if os.environ.get("RAILWAY_ENVIRONMENT") or "railway" in os.getenv("HOSTNAME", "").lower():
    if not DB_PATH.startswith("/tmp/"):
        DB_PATH = os.path.join("/tmp", os.path.basename(DB_PATH))

if os.environ.get("RAILWAY_ENVIRONMENT") or "railway" in os.getenv("HOSTNAME", "").lower():
    # Ensure DB is in a writable directory on Railway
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

# --- Database Initialization ---
def init_db():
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

@app.post("/api/vault/commit")
async def commit_mandate(payload: MandateRequest):
    # Resolve the operator's Sovereign ID
    sov_id = id_manager.get_id_for_email(payload.operator_email)
    success, vault_hash = vault.commit_mandate(payload.mandate, sov_id)
    if success:
        return {"status": "committed", "hash": vault_hash, "operator_id": sov_id, "message": "Mandate locked in Cold Vault."}
    raise HTTPException(status_code=500, detail="Failed to commit mandate.")


@app.get("/api/vault/truth")
async def get_truth():
    return {"truth": vault.get_sovereign_truth(), "integrity": vault.verify_vault_integrity()}

@app.get("/api/authority/check")
async def check_authority(email: str, requested_level: int, db=Depends(get_db)):
    """
    Validates if the operator's current tier allows the requested Authority Level.
    L1: Sentry | L2: Governor | L3: Sovereign | L4: Enterprise/Custom
    """
    user_sub = db.execute("SELECT tier FROM subscriptions WHERE email = ? AND status = 'active'", (email.lower(),)).fetchone()
    tier = user_sub['tier'] if user_sub else 'SENTRY'

    # Mapping Tier to Max Authority Level
    tier_limits = {
        "SENTRY": 1,
        "GOVERNOR": 2,
        "SOVEREIGN": 3,
        "ENTERPRISE": 4
    }

    max_level = tier_limits.get(tier, 1)
    if requested_level > max_level:
        # Find the name of the tier required for the requested level
        required_tier = next((t for t, l in tier_limits.items() if l == requested_level), "ENTERPRISE")
        raise HTTPException(status_code=403, detail=f"Authority Level {requested_level} requires {required_tier} tier.")

    return {"status": "authorized", "max_level": max_level}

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
    uvicorn.run(app, host="0.0.0.0", port=8000)

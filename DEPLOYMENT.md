# Production Deployment Guide for Sovereign Hub

## 🚀 Quick Start (One-Click Deploy)

### 1. Backend (Railway.app / Render.com)
1. Push this repository to GitHub.
2. Connect your GitHub account to **Railway.app**.
3. Create a new project from this repository.
4. Add the following **Environment Variables** in the Railway dashboard:
   - `STRIPE_SECRET_KEY`: Your Stripe Secret Key (sk_test_...)
   - `STRIPE_PUBLISHABLE_KEY`: Your Stripe Publishable Key (pk_test_...)
   - `STRIPE_WEBHOOK_SECRET`: Your Stripe Webhook Signing Secret
   - `DATABASE_URL`: `sqlite:///./sovereign_hub.db` (For initial launch)
   - `PORT`: `8000`

### 2. Frontend (Vercel / Netlify)
1. Connect the same GitHub repository to **Vercel**.
2. Set the "Root Directory" to `ui`.
3. Add the environment variable:
   - `NEXT_PUBLIC_API_URL`: Your Railway Backend URL (e.g., `https://sovereign-hub-production.up.railway.app`)
4. Deploy.

---

## 🛡️ Institutional Security Checklist
- [ ] **SSL/TLS**: Ensure both frontend and backend are running on HTTPS (Automatic with Vercel/Railway).
- [ ] **Stripe Webhooks**: Set the webhook URL in Stripe Dashboard to `https://your-backend.railway.app/api/stripe/webhook`.
- [ ] **Database Migration**: Once you hit 100+ users, migrate from SQLite to PostgreSQL (Managed via Railway).
- [ ] **CORS Configuration**: Update `main.py` to allow requests only from your Vercel domain.

## 💰 Revenue Model
- **Sentry Tier**: $10/mo (Observability)
- **Governor Tier**: $25/mo (Active Veto)
- **Sovereign Tier**: $50/mo (Immutable Vault)

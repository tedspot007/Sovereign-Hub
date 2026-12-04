
# Production Deployment Manifest & Checklist
# =========================================

## 1. Software Bill of Materials (SBOM)
- Application: Sovereign Hub v2.0.1
- Distribution: Electron Wrapper (.exe)
- Backend: FastAPI (Python 3.12+)
- Database: SQLite (Local-First) / PostgreSQL (Cloud)
- Identity: SOV-ID (Deterministic Hash-based)
- Governance: Sovereign Eye (Semantic Drift) + RBAC (Multi-Sig)

## 2. Build Pipeline
1. **Obfuscation**: `npm run obfuscate` (Compiles Python to .pyc bytecode)
2. **Packaging**: `npm run dist` (Electron-builder NSIS installer)
3. **Distribution**: Host .exe on `storage.giveme2.com/downloads/`

## 3. Critical Security Constraints
- [ ] Backend logic obfuscated? (Yes/No)
- [ ] Database path set to `/tmp` for Railway? (Yes/No)
- [ ] JWT tokens marked as HTTP-Only? (Yes/No)
- [ ] SOV-ID activation flow verified? (Yes/No)
- [ ] Cold Vault integrity check implemented? (Yes/No)

## 4. Launch Sequence
1. Deploy FastAPI backend to Railway.app
2. Configure Cloudflare DNS Proxy
3. Release .exe installer to Client Portal
4. Issue Institutional Activation Keys

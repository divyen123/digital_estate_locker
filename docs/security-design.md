# Security Architecture & Design — Digital Estate Planner

## 1. Implementation Status Matrix

To avoid ambiguity, this table separates **what is active in Phase 1** from **what is designed for future phases**:

| Control / Feature | Phase 1 Status | Planned Target Phase |
| :--- | :--- | :--- |
| Environment variable isolation (`.env` excluded from Git) | **Implemented** | Phase 1 |
| Origin-restricted CORS (`FRONTEND_URL`) | **Implemented** | Phase 1 |
| HTTP security headers via `helmet` | **Implemented** | Phase 1 |
| JSON body parsing & centralized error masking (`NODE_ENV`) | **Implemented** | Phase 1 |
| MongoDB credential externalization (`MONGODB_URI`) | **Implemented** | Phase 1 |
| Argon2id password & PIN hashing | *Planned* | Phase 2 |
| Server-side sessions (`HttpOnly`, `SameSite`, `Secure` cookies) | *Planned* | Phase 2 |
| WebAuthn / Passkeys (`FIDO2`) | *Planned* | Phase 2 |
| Six-digit PIN App Lock | *Planned* | Phase 2 |
| AES-256-GCM vault asset encryption | *Planned* | Phase 3 |
| Shamir's Secret Sharing (`t-of-n` threshold splitting) | *Planned* | Phase 4 |
| Trusted-contact verification & quorum workflow | *Planned* | Phase 4–5 |
| Dead-Man's Switch safeguards & cooling-off period | *Planned* | Phase 5 |

---

## 2. Phase 1 Security Baseline (Implemented)

1. **Zero Hardcoded Secrets:** Database URIs and origin URLs are read strictly from `.env` via `dotenv`, with `.env*` (except `.env.example`) ignored in `.gitignore`.
2. **Frontend/Backend Boundary:** Only `VITE_API_URL` is exposed to the Vite client bundle. Database strings and server configuration remain strictly inside `backend/`.
3. **CORS Hardening:** The Express API configures `cors` to accept requests from `process.env.FRONTEND_URL` (defaulting to `http://localhost:5173` in local development).
4. **HTTP Security Headers:** `helmet()` attaches protective headers (`X-Content-Type-Options`, `X-Frame-Options` / `frame-ancestors`, `Referrer-Policy`, etc.).
5. **Safe Error Handling:** `middleware/errorHandler.js` prevents stack trace leakage when `NODE_ENV=production`.
6. **Truthful Health Telemetry:** `/api/health/database` checks live `mongoose.connection.readyState` and returns HTTP `503` when disconnected.

---

## 3. Planned Security Controls (Future Phases)

### 3.1 Argon2id Password Hashing
- User passwords (and App Lock 6-digit PINs) will be hashed with **Argon2id** (memory-hard KDF resistant to GPU/ASIC cracking) with per-record cryptographic salts and strict memory/iteration/parallelism parameters.
- Passwords will never be logged, cached, or stored reversibly.

### 3.2 Server-Side Sessions
- Rather than storing long-lived bearer JWTs in `localStorage` (vulnerable to XSS exfiltration), sessions will be stored server-side in MongoDB (`Sessions` collection) referenced by an opaque high-entropy token inside an `HttpOnly`, `SameSite=Lax` (or `Strict`), `Secure` cookie.
- Supports immediate session revocation, active device listing, and step-up elevation flags for sensitive vault exports or estate-policy changes.

### 3.3 WebAuthn / Passkeys
- Passwordless and phishing-resistant multi-factor authentication using FIDO2/WebAuthn (`Passkeys` collection).
- Cryptographic origin binding protects against phishing domains, while biometric/hardware user verification adds strong step-up assurance before modifying trusted contacts or recovery thresholds.

### 3.4 Six-Digit PIN App Lock
- A local/session App Lock layer requiring a 6-digit PIN (or WebAuthn re-verification) after an inactivity timeout.
- Prevents casual access on an unlocked phone or laptop, enforces exponential backoff and forced full-reauthentication after consecutive failed attempts, and stores only an Argon2id verifier server-side.

### 3.5 AES-256-GCM Encryption
- Sensitive vault payloads (`DigitalAssets`) will use **AES-256-GCM** authenticated encryption:
  - Unique 96-bit random IV/nonce per encryption operation (never reused under the same key).
  - Additional Authenticated Data (AAD) binding ciphertext to `ownerId`, `assetId`, and `keyVersion` to prevent record-swapping attacks.
  - Authentication tag verification before decryption to detect tampering.
- Vault Data Encryption Keys (DEKs) are wrapped by Key Encryption Keys (KEKs) and recovery shares so data can be re-keyed or recovered without re-encrypting every record from scratch.

### 3.6 Shamir's Secret Sharing (`t-of-n`)
- To avoid a single point of failure (either total loss if a user loses their device, or unilateral compromise by one contact or server administrator), the vault recovery key is split using **Shamir's Secret Sharing** over $GF(2^8)$ into $n$ shares with threshold $t$ (e.g., 2-of-3 or 3-of-5).
- Fewer than $t$ shares reveal zero information about the underlying secret.
- Shares are distributed across distinct custodians (verified trusted contacts, optional offline owner recovery kit, and/or policy-gated platform escrow).

### 3.7 Trusted-Contact Verification
- Trusted contacts must verify identity via time-limited signed invitations and multi-factor verification before holding active shares or approving an emergency release.
- Role separation (`verifier`, `executor`, `beneficiary`, `recovery_custodian`) enforces least privilege so a contact who confirms an emergency does not automatically gain access to assets not assigned to them.

### 3.8 Dead-Man's Switch Safeguards
To prevent false-positive releases (e.g., while traveling offline or missing a single email), the Dead-Man's Switch requires layered safeguards:
1. **Multi-channel Pre-Trigger Reminders:** Escalating notifications across configurable check-in windows before entering grace mode.
2. **Grace Period:** Secondary waiting period after a missed check-in deadline before opening an emergency case.
3. **Cooling-Off Window & Owner Veto:** Even after a switch triggers or contacts initiate an emergency request, a mandatory cooling-off timer gives the owner one-click veto power from any verified channel.
4. **Quorum & Policy Gate:** Release requires meeting the configured trusted-contact approval quorum and threshold Shamir share reconstruction.
5. **Immutable Audit Trail:** Every reminder, veto, approval, and share submission is recorded in `AuditLogs`.

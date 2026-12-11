# Security Architecture & Design — Digital Estate Planner

## 1. Implementation Status Matrix

| Control / Feature | Status | Phase |
| :--- | :--- | :--- |
| Environment variable isolation (`.env` excluded from Git) | **Implemented** | Phase 1 |
| Origin-restricted credentialed CORS (`FRONTEND_URL`) | **Implemented** | Phase 1–2 |
| HTTP security headers via `helmet` | **Implemented** | Phase 1–2 |
| Safe error masking (`NODE_ENV`) & truthful DB health | **Implemented** | Phase 1 |
| Argon2id password & OTP hashing | **Implemented** | Phase 2 |
| Server-side MongoDB sessions (`express-session` + `connect-mongo`) | **Implemented** | Phase 2 |
| Email verification & password reset (hashed single-use tokens) | **Implemented** | Phase 2 |
| Unrecognized-device email OTP & trusted-device cookie management | **Implemented** | Phase 2 |
| Double-submit CSRF protection (`csrf-csrf`) & Origin checks | **Implemented** | Phase 2 |
| Route-level rate limiting (`express-rate-limit`) | **Implemented** | Phase 2 |
| WebAuthn / Passkeys (`FIDO2`) | *Planned* | Phase 3 |
| Six-digit PIN App Lock | *Planned* | Phase 3 |
| AES-256-GCM vault asset encryption | *Planned* | Phase 3 |
| Shamir's Secret Sharing (`t-of-n` threshold splitting) | *Planned* | Phase 4 |
| Trusted-contact verification & quorum workflow | *Planned* | Phase 4–5 |
| Dead-Man's Switch safeguards & cooling-off period | *Planned* | Phase 5 |

---

## 2. Implemented Security Controls (Phases 1 & 2)

1. **Password Security (`backend/services/passwordService.js`):**
   - Uses `argon2.argon2id` (`memoryCost: 65536`, `timeCost: 3`, `parallelism: 1`) with automatic CSPRNG salts.
   - Enforces min 8 / max 128 characters + complexity without silent truncation.
   - Uses dummy Argon2id verification on nonexistent login emails to reduce timing side channels.
2. **Token & OTP Hygiene (`backend/utils/crypto.js`):**
   - Verification, password reset, trusted-device, and pending-challenge tokens use 256-bit `crypto.randomBytes(32)` and only SHA-256 hashes persist in MongoDB.
   - 6-digit OTPs use `crypto.randomInt`, are hashed with Argon2id, expire in 5 minutes, allow max 5 failed attempts, and are atomically consumed (`consumedAt`) on first valid submission.
3. **Server-Side Sessions & Cookies (`backend/config/security.js`, `backend/services/sessionService.js`):**
   - Stored in MongoDB via `connect-mongo`; `MemoryStore` is never used.
   - `req.session.regenerate()` prevents session fixation on login and device verification.
   - All cookies use `HttpOnly`, `SameSite=Lax`, `Path=/`, `Secure` in production, and `__Host-` prefixes in production.
   - Session list responses expose UUID `sessionPublicId` and metadata only—never raw session IDs or cookies.
4. **CSRF, CORS & Origin Defense (`backend/middleware/csrfMiddleware.js`, `backend/app.js`):**
   - Credentialed CORS strictly restricts origins to `FRONTEND_URL` (no wildcard `*`).
   - All mutating endpoints verify `Origin`/`Referer` headers and `csrf-csrf` HMAC double-submit tokens (`X-CSRF-Token`).
5. **Password Reset Invalidation:**
   - Completing a password reset invalidates the reset token, revokes every session in MongoDB, revokes all `TrustedDevice` records, checks `passwordChangedAt` inside `requireAuth`, and requires fresh login.

---

## 3. Planned Security Controls (Phases 3–5)

- **WebAuthn / Passkeys & Six-Digit PIN App Lock (Phase 3):** Phishing-resistant FIDO2 step-up authentication and session-independent quick-lock controls.
- **AES-256-GCM Encryption (Phase 3):** Authenticated encryption with per-record 96-bit IVs and AAD binding ciphertext to `ownerId`, `assetId`, and `keyVersion`.
- **Shamir's Secret Sharing & Trusted Contacts (Phase 4):** Threshold $t$-of-$n$ recovery shares distributed across verified custodians.
- **Dead-Man's Switch Safeguards (Phase 5):** Multi-stage reminders, grace periods, mandatory cooling-off timers, owner veto rights, and quorum verification.

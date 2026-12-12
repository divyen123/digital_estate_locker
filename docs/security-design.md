# Security Architecture & Design — Digital Estate Planner

## 1. Implementation Status Matrix

| Control / Feature | Status | Phase |
| :--- | :--- | :--- |
| Environment variable isolation (`.env` excluded from Git) | **Implemented** | Phase 1 |
| Origin-restricted credentialed CORS (`FRONTEND_URL` + `X-App-Unlock-Token`) | **Implemented** | Phase 1–3 |
| HTTP security headers via `helmet` | **Implemented** | Phase 1–2 |
| Safe error masking (`NODE_ENV`) & truthful DB health | **Implemented** | Phase 1 |
| Argon2id password & OTP hashing | **Implemented** | Phase 2 |
| Server-side MongoDB sessions (`express-session` + `connect-mongo`) | **Implemented** | Phase 2 |
| Email verification & password reset (hashed single-use tokens) | **Implemented** | Phase 2 |
| Unrecognized-device email OTP & trusted-device cookie management | **Implemented** | Phase 2 |
| Double-submit CSRF protection (`csrf-csrf`) & Origin checks | **Implemented** | Phase 2 |
| Route-level rate limiting (`express-rate-limit`) | **Implemented** | Phase 2–3 |
| WebAuthn / Passkeys (`FIDO2` via `@simplewebauthn/server` & `@simplewebauthn/browser`) | **Implemented** | Phase 3 |
| Six-digit PIN App Lock fallback (Argon2id + progressive cooldowns) | **Implemented** | Phase 3 |
| Backend-enforced `AppUnlockGrant` (`requireAppUnlock`, inactivity & manual lock) | **Implemented** | Phase 3 |
| Recent password re-authentication (`requireRecentAuth`) | **Implemented** | Phase 3 |
| AES-256-GCM vault asset encryption | *Planned* | Phase 4 |
| Shamir's Secret Sharing (`t-of-n` threshold splitting) | *Planned* | Phase 4 |
| Trusted-contact verification & quorum workflow | *Planned* | Phase 4–5 |
| Dead-Man's Switch safeguards & cooling-off period | *Planned* | Phase 5 |

---

## 2. Implemented Security Controls (Phases 1–3)

1. **Password Security (`backend/services/passwordService.js`):**
   - Uses `argon2.argon2id` (`memoryCost: 65536`, `timeCost: 3`, `parallelism: 1`) with automatic CSPRNG salts.
   - Enforces min 8 / max 128 characters + complexity without silent truncation.
   - Uses dummy Argon2id verification on nonexistent login emails and unconfigured PIN probes to mitigate timing side channels.
2. **Token, OTP & Constant-Time Digest Verification (`backend/utils/crypto.js`):**
   - Verification, password reset, trusted-device, pending-challenge, and App Unlock tokens use 256-bit `crypto.randomBytes(32)` and only SHA-256 hashes persist in MongoDB.
   - Unlock grant comparisons verify token digests and session-binding digests (`sha256(req.sessionID)`) using `crypto.timingSafeEqual`.
   - 6-digit OTPs use `crypto.randomInt`, are hashed with Argon2id, expire in 5 minutes, allow max 5 failed attempts, and are atomically consumed (`consumedAt`).
3. **Server-Side Sessions & Cookies (`backend/config/security.js`, `backend/services/sessionService.js`):**
   - Stored in MongoDB via `connect-mongo`; `MemoryStore` is never used.
   - `req.session.regenerate()` prevents session fixation on login and device verification.
   - All cookies use `HttpOnly`, `SameSite=Lax`, `Path=/`, `Secure` in production, and `__Host-` prefixes in production.
4. **App Lock & Biometric WebAuthn (`backend/services/appLockService.js`, `backend/services/webauthnService.js`, `backend/middleware/requireAppUnlock.js`):**
   - App Lock is cleanly separated from Phase 2 account authentication: locking revokes `AppUnlockGrant` records while keeping the login session intact (`401 APP_LOCK_REQUIRED` vs `401 UNAUTHENTICATED`).
   - WebAuthn ceremonies enforce `userVerification: "required"`, RP ID and origin checks, session-bound single-use 5-minute challenges, and clone/replay protection via signature counter strategy (allowing stationary `0` counters on synced platform passkeys while rejecting decremented non-zero counters).
   - Zero biometric images or raw templates are collected or stored—only COSE public keys and non-sensitive authenticator metadata reside in MongoDB.
   - Six-digit fallback PINs are hashed with Argon2id, strictly validated, protected by IP rate limiters plus progressive temporary lockouts (`15s -> 1m -> 5m -> 15m` starting at 4 consecutive failures), and reset failure counts only after valid verification.
   - Unlock tokens live strictly in frontend JavaScript RAM (`X-App-Unlock-Token`), never in `localStorage`, `sessionStorage`, `IndexedDB`, or cookies, ensuring page loads, refreshes, and new tabs always start locked.
5. **Lifecycle & Revocation Coupling (`authController.js`, `securityController.js`):**
   - Password reset, global session revocation, individual session revocation, remote trusted-device revocation, current trusted-device revocation, and logout revoke matching `AppUnlockGrant` records so unlock grants can never outlive their parent session or trust boundary.

---

## 3. Planned Security Controls (Phases 4–5)

- **AES-256-GCM Encryption (Phase 4):** Authenticated encryption with per-record 96-bit IVs and AAD binding ciphertext to `ownerId`, `assetId`, and `keyVersion`.
- **Shamir's Secret Sharing & Trusted Contacts (Phase 4):** Threshold $t$-of-$n$ recovery shares distributed across verified custodians.
- **Dead-Man's Switch Safeguards (Phase 5):** Multi-stage reminders, grace periods, mandatory cooling-off timers, owner veto rights, and quorum verification.

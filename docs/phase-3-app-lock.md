# Phase 3: App Lock & Biometric Authentication — Digital Estate Planner

## 1. Overview & Architectural Separation

Phase 3 adds a backend-enforced in-application lock layer (**App Lock**) on top of Phase 2 authentication (`express-session` + `connect-mongo` + Argon2id accounts).

**Strict Separation Invariant:**
- **Account Authentication (Phase 2):** Managed via `express-session` MongoDB records and HttpOnly cookie `dep.sid` (`__Host-dep.sid` in production).
- **App Lock Authorization (Phase 3):** Managed via MongoDB `AppUnlockGrant` records (`tokenHash` + `sessionBindingHash`) paired with a volatile high-entropy unlock token stored **only in client JavaScript RAM** and sent as `X-App-Unlock-Token`.
- Locking the application (reopening, browser reload, manual `Lock Now`, or 5-minute inactivity) revokes only App Lock grants and preserves the Phase 2 login session (`GET /api/auth/me` remains `200`). Protected APIs return `HTTP 401` with `code: "APP_LOCK_REQUIRED"` instead of `"UNAUTHENTICATED"`.

```mermaid
flowchart TD
    A[Authenticated User Opens Tab / Reloads Page] --> B[inMemoryUnlockToken is null in RAM]
    B --> C[GET /api/app-lock/status]
    C -->|enabled = false| D[Render Protected Route UI]
    C -->|enabled = true| E[Render AppLockScreen - Protected UI Not Mounted]
    E -->|Biometrics / Passkey| F[POST webauthn/authenticate/options -> WebAuthn -> verify]
    E -->|6-Digit PIN| G[POST /api/app-lock/pin/verify]
    F & G -->|Verified by Backend| H[Create AppUnlockGrant + Return raw token once]
    H --> I[Frontend stores token in JS RAM only -> Attach X-App-Unlock-Token]
    I --> D
    D -->|Manual Lock / 5-min Idle / Reload| J[Clear RAM token + Revoke Grant]
    J --> E
```

---

## 2. Initial Default Preferences

Every newly initialized `AppLockSettings` document uses exact Phase 3 defaults (`enabled: false` until the user configures a passkey or 6-digit PIN):

| Setting | Default Value | Editable? |
| :--- | :--- | :--- |
| Lock Behavior | Both reopening & inactivity (`lockOnReopen: true`, `lockOnInactivity: true`) | `lockOnInactivity` editable (reopen always enforced) |
| Inactivity Timeout | `300` seconds (**5 minutes**) | Yes (`60s–1800s`) |
| Primary Method | `webauthn` (platform authenticator, `userVerification: "required"`) | Yes (`webauthn` / `pin`) |
| Fallback Method | `pin` (6-digit numeric Argon2id PIN) | Fixed fallback |
| Fresh Page Load | Locked (`true`) | Fixed |
| Browser Refresh | Locked (`true`) | Fixed |
| Manual Lock | Supported (`true`) | Fixed |

---

## 3. WebAuthn / Passkey Architecture

Implemented with `@simplewebauthn/server` (`v14.2.0`) and `@simplewebauthn/browser` (`v14.2.0`):

1. **Challenge Issuance:**
   - Cryptographically random challenges are stored in `WebAuthnChallenge` bound to `(userId, sha256(req.sessionID), type)` with a 5-minute expiration.
   - `userVerification: "required"` is enforced on both registration and authentication ceremonies. Platform authenticators are preferred by default (`authenticatorAttachment: "platform"`), with an optional `any` scope for external security keys.
2. **Atomic Verification & Storage:**
   - Challenges are consumed atomically once (`findOneAndUpdate(..., { consumedAt: now })`), blocking concurrent replay and expired challenges.
   - `expectedRPID` and `expectedOrigin` are validated strictly against server config (`WEBAUTHN_RP_ID`, `WEBAUTHN_ORIGIN`, fallback `FRONTEND_URL`).
   - Only `credentialId` (Base64URL), COSE public key bytes (`select: false`), `aaguid`, `transports`, device/backup flags, and `counter` are persisted in `PasskeyCredential`. Zero biometric templates or images are ever collected or stored.
3. **Counter Strategy:**
   - Synced/mobile passkeys that keep a constant `counter === 0` are accepted cleanly (`0 -> 0`).
   - Hardware or TPM authenticators with non-zero counters (`credential.counter > 0`) must advance monotonically (`newCounter > credential.counter`); counter regressions reject with `401 WEBAUTHN_COUNTER_ERROR`.
4. **Last-Method Invariant & Re-Authentication:**
   - Adding or revoking passkeys requires recent password confirmation (`POST /api/auth/reauthenticate` stamping `req.session.reauthenticatedAt` for 5 minutes).
   - Deleting the last active passkey while App Lock is enabled and no PIN exists is rejected with `400 LAST_UNLOCK_METHOD_REQUIRED`.
   - Frontend uses `PublicKeyCredential.getClientCapabilities()` fallback detection and progressive Signal API synchronization (`signalAllAcceptedCredentials` / `signalUnknownCredential`) using server-provided `rpId` and opaque Base64URL `webauthnUserId`.

```mermaid
sequenceDiagram
    participant U as Browser UI
    participant S as Express + SimpleWebAuthn
    participant DB as MongoDB
    U->>S: POST /api/app-lock/webauthn/authenticate/options
    S->>DB: Save single-use WebAuthnChallenge (sessionBindingHash, 5m TTL)
    S-->>U: PublicKeyCredentialRequestOptionsJSON (UV required)
    U->>U: startAuthentication() -> navigator.credentials.get()
    U->>S: POST /api/app-lock/webauthn/authenticate/verify (assertion + X-CSRF-Token)
    S->>DB: Atomic claim WebAuthnChallenge & lookup PasskeyCredential
    S->>S: Verify origin, RP ID, UV flag, ECDSA/EdDSA signature, counter
    S->>DB: Issue AppUnlockGrant (sha256(token), sha256(sessionID))
    S-->>U: { unlockToken, grant, status } (RAM only)
```

---

## 4. Six-Digit PIN Security

- **Format & Storage:** Accepts strictly 6 numeric digits (`/^\d{6}$/`). Hashed immediately with **Argon2id** (`64 MiB`, `timeCost: 3`); raw PINs are never logged, stored, or returned.
- **Abuse & Timing Defenses:**
  - Protected by `pinVerifyLimiter` (`express-rate-limit`) plus per-account progressive lockouts (`4 -> 15s`, `5 -> 1m`, `6 -> 5m`, `7+ -> 15m`) returning `429 PIN_TEMPORARILY_LOCKED`.
  - Runs dummy Argon2id verification if PIN hash is absent and uses identical error payloads (`401 INVALID_PIN`) on mismatches. Failure counters reset only upon valid PIN verification.
- **Change, Disable & Recovery:**
  - Setup, change, and disable require active unlock (when enabled) plus recent password confirmation (`requireRecentAuth`).
  - No unauthenticated PIN reset endpoint exists. A user who forgets their PIN with no passkey can disable App Lock only by submitting their full account password to `POST /api/app-lock/disable` (or logging out and using Phase 2 email password reset).

---

## 5. Unlock-Token Lifecycle, Session Binding & Inactivity

- **Storage Rule:** `unlockToken` (`32-byte` CSPRNG hex) is returned once in JSON responses and retained solely inside a closure variable in `frontend/src/services/api.js`. It is never saved to `localStorage`, `sessionStorage`, `IndexedDB`, or cookies.
- **Middleware (`requireAppUnlock`):**
  1. Confirms `req.user` (Phase 2 `requireAuth`) and loads `AppLockSettings`.
  2. When `enabled === false`, permits access (preserving Phase 2 compatibility).
  3. Validates `X-App-Unlock-Token` format, computes SHA-256 `tokenHash`, verifies `tokenHash` and `sessionBindingHash = sha256(req.sessionID)` via `crypto.timingSafeEqual`.
  4. Rejects revoked grants, grants predating `passwordChangedAt`, expired grants (`expiresAt`), and idle grants where `Date.now() - lastActivityAt >= inactivityTimeoutMs` (`401 APP_LOCK_REQUIRED`).
  5. Debounces/updates `lastActivityAt` on valid protected API calls and explicit foreground `POST /api/app-lock/activity` heartbeats.
- **Inactivity, Refresh & Cross-Tab Behavior:**
  - **Fresh load / Refresh / New Tab:** Always starts with `inMemoryUnlockToken = null` so `AppLockGate` mounts `<AppLockScreen />` immediately without flashing protected routes.
  - **Background Tab Throttling Defense:** `AppLockContext` measures real wall-clock elapsed time (`Date.now() - lastActivityRef.current`) on throttled intervals plus `visibilitychange` and `window.focus` events—returning to an idle background tab after 5+ minutes locks instantaneously locally and on the backend.
  - **Manual Lock & Multi-Tab Sync:** `Lock Now` (`POST /api/app-lock/lock`) revokes every `AppUnlockGrant` bound to `req.sessionID` (invalidating all tabs sharing that session immediately on the backend) and emits a zero-secret `APP_LOCKED` message over `BroadcastChannel("dep_app_lock")`. If offline, the UI fails closed locally.

---

## 6. Lifecycle Integration with Phase 2

| Event | Effect on Login Session | Effect on `AppUnlockGrant` |
| :--- | :--- | :--- |
| Manual `Lock Now` / Idle Timeout | Stays active | Session grants revoked (`revokedAt`) |
| `POST /api/auth/logout` | Session destroyed | Current session grants revoked |
| `DELETE /api/security/sessions/:id` | Target session destroyed | Target session grants revoked |
| `DELETE /api/security/sessions` | All sessions destroyed | All user grants revoked |
| `DELETE /api/security/devices/:id` (Remote) | Bound sessions revoked | Bound grants revoked |
| `DELETE /api/security/devices/:id` (Current) | `dep.td` cleared; session stays active | Current session unlock grants revoked (`relocked: true`) |
| `POST /api/auth/reset-password` | All sessions & trusted devices revoked | All user unlock grants & challenges revoked |

---

## 7. API Endpoints Summary (Phase 3)

| Method & Path | Middlewares | Purpose |
| :--- | :--- | :--- |
| `POST /api/auth/reauthenticate` | `requireAuth`, `csrfProtection`, `reauthLimiter` | Confirm account password for 5-min step-up window |
| `GET /api/app-lock/status` | `requireAuth` | Fetch safe settings, enrolled counts, RP ID, and probe token validity |
| `GET /api/app-lock/protected-demo` | `requireAuth`, `requireAppUnlock` | Protected Phase 3 endpoint proving server-side unlock enforcement |
| `POST /api/app-lock/activity` | `requireAuth`, `csrfProtection`, `requireAppUnlock` | Refresh `lastActivityAt` on active foreground interactions |
| `POST /api/app-lock/lock` | `requireAuth`, `csrfProtection` | Manual lock (`Lock Now`); revokes unlock grants |
| `POST /api/app-lock/enable` | `requireAuth`, `csrfProtection`, `requireAppUnlock`, `requireRecentAuth` | Enable App Lock (requires >= 1 PIN or passkey) |
| `POST /api/app-lock/disable` | `requireAuth`, `csrfProtection`, `pinManageLimiter` | Disable App Lock via recent re-auth or inline password check |
| `PATCH /api/app-lock/settings` | `requireAuth`, `csrfProtection`, `requireAppUnlock`, `requireRecentAuth` | Update `inactivityTimeoutSeconds`, `lockOnInactivity`, `primaryMethod` |
| `POST /api/app-lock/pin/setup` | `requireAuth`, `csrfProtection`, `requireAppUnlock`, `requireRecentAuth` | Configure initial 6-digit PIN |
| `POST /api/app-lock/pin/verify` | `requireAuth`, `csrfProtection`, `pinVerifyLimiter` | Unlock app while locked using 6-digit PIN |
| `POST /api/app-lock/pin/change` | `requireAuth`, `csrfProtection`, `requireAppUnlock`, `requireRecentAuth` | Rotate 6-digit PIN |
| `POST /api/app-lock/pin/disable` | `requireAuth`, `csrfProtection`, `requireAppUnlock`, `requireRecentAuth` | Remove PIN (blocked if last unlock method while enabled) |
| `POST /api/app-lock/webauthn/register/options` | `requireAuth`, `csrfProtection`, `requireAppUnlock`, `requireRecentAuth` | Generate passkey registration challenge |
| `POST /api/app-lock/webauthn/register/verify` | `requireAuth`, `csrfProtection`, `requireAppUnlock`, `requireRecentAuth` | Verify attestation & save passkey |
| `POST /api/app-lock/webauthn/authenticate/options` | `requireAuth`, `csrfProtection`, `webauthnLimiter` | Generate passkey unlock challenge while locked |
| `POST /api/app-lock/webauthn/authenticate/verify` | `requireAuth`, `csrfProtection`, `webauthnLimiter` | Verify assertion & issue unlock grant |
| `GET /api/app-lock/webauthn/credentials` | `requireAuth`, `requireAppUnlock` | List active registered passkeys + `rpId` & `userId` |
| `PATCH /api/app-lock/webauthn/credentials/:credentialId` | `requireAuth`, `csrfProtection`, `requireAppUnlock` | Rename passkey label |
| `DELETE /api/app-lock/webauthn/credentials/:credentialId` | `requireAuth`, `csrfProtection`, `requireAppUnlock`, `requireRecentAuth` | Revoke passkey (blocked if final method while enabled) |

*(Note: `/api/security/sessions*` and `/api/security/devices*` now also enforce `requireAppUnlock` after `requireAuth`.)*

---

## 8. Environment Variables & Known Limitations

- `WEBAUTHN_RP_NAME` (default `Digital Estate Planner`)
- `WEBAUTHN_RP_ID` (default hostname of `FRONTEND_URL`, e.g. `localhost` in dev)
- `WEBAUTHN_ORIGIN` (comma-separated allowed WebAuthn origins, defaulting to `FRONTEND_URL`; production must use `https://`)
- `APP_LOCK_DEFAULT_INACTIVITY_MS` (default `300000`)

**Security Limitations:**
- Six-digit PINs inherently possess lower entropy than account passwords; therefore, App Lock acts strictly as a secondary convenience/device-lock layer inside an active session—never as a substitute for Argon2id passwords or WebAuthn keys.
- Because Chrome Headless/automated environments without hardware authenticators may not provide a native biometrics dialog, live browser QA tests WebAuthn feature detection + PIN lifecycle end-to-end, while cryptographic ES256 WebAuthn registration/assertion/counter tests run against `@simplewebauthn/server` in `backend/tests/phase3.test.js`.
- Phase 4+ modules (AES-256-GCM asset vault, Shamir's Secret Sharing, Trusted Contacts, Dead-Man's Switch) remain intentionally unimplemented.

---

## 9. Testing Results

Verified after final source edits:

- **ESLint (`npm run lint`):** Passed (`0` errors, `0` warnings across `frontend` and `backend`).
- **Production Frontend Build (`npm run build`):** Passed (`vite build` bundled `2338` modules cleanly in `1.19s`).
- **Automated Integration Suites (`npm test`):** `13/13` tests passed across `2` suites (`0` failed, `0` skipped):
  - `backend/tests/phase2.test.js`: `8/8` passing (Phase 1 health, CSRF/Origin/CORS, registration/verification, OTP device recognition, session/device isolation, password reset invalidation, rate limiting).
  - `backend/tests/phase3.test.js`: `5/5` passing (initial default posture, recent password re-authentication, ES256 WebAuthn registration/assertion/UV/origin/challenge/counter protections, Argon2id 6-digit PIN progressive lockouts/change/disable/recovery, `AppUnlockGrant` session binding, 5-min backend inactivity expiry, manual lock cross-tab grant revocation, and Phase 2 logout/session/trusted-device/password-reset revocation integration).
- **Live Browser E2E Verification (`http://localhost:5173` & isolated QA harness `http://localhost:5175`):**
  - Confirmed registration, email verification, OTP sign-in, recent password confirmation, 6-digit PIN setup, `/api/app-lock/protected-demo` guard before/after enable, full reload immediate `<AppLockScreen />` lock with zero dashboard leak, wrong PIN `401` rejection, valid PIN `200` unlock, `Lock Now` cross-tab `401 APP_LOCK_REQUIRED` while `/api/auth/me` remained `200`, password recovery disable, zero uncaught console/page errors, and zero horizontal overflow on `390x844` mobile layout. (Direct `localStorage`/`sessionStorage` inspection inside the live browser evaluate sandbox was restricted by the tool sandbox; static grep across `frontend/src` confirmed zero `localStorage`, `sessionStorage`, or `indexedDB` references, and full browser reload confirmed no persisted unlock tokens.)


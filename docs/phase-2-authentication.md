# Phase 2 — Authentication & Account Management

This document details the Phase 2 authentication architecture, cryptographic safeguards, database collections, HTTP API contracts, cookie configuration, email setup, and known limitations of **Digital Estate Planner**.

---

## 1. Overview & Strict Scope

Phase 2 implements full user account lifecycle and session governance on top of the Phase 1 monorepo foundation:

- **Implemented in Phase 2:** User registration, email verification (+ rate-limited resend), Argon2id password hashing, login, MongoDB server-side sessions (`express-session` + `connect-mongo`), new/unrecognized-device email OTP verification, trusted-device cookies & revocation, forgot-password / reset-password, active session inspection & revocation, CSRF protection, Origin validation, rate limiting, and protected frontend/backend routes.
- **Not Implemented (Phase 3+):** 6-digit PIN App Lock, biometric/WebAuthn passkeys, AES-256-GCM vault asset storage, Shamir's Secret Sharing, trusted-contact inheritance release, and Dead-Man's Switch check-ins.

---

## 2. Core Workflows

### 2.1 Registration & Email Verification

```mermaid
sequenceDiagram
    participant U as User Browser
    participant FE as React SPA
    participant API as Express Auth API
    participant DB as MongoDB
    participant SMTP as Nodemailer SMTP

    U->>FE: Submit name, email, password
    FE->>API: POST /api/auth/register (with X-CSRF-Token)
    API->>API: Validate fields, normalize email, hash password (Argon2id)
    API->>DB: Store User (emailVerified=false, tokenHash, expiresAt)
    API->>SMTP: Send verification link (?token=rawToken)
    API-->>FE: 201 Generic non-enumerating success message
    U->>FE: Open /verify-email?token=rawToken
    FE->>API: POST /api/auth/verify-email (token)
    API->>DB: Match SHA-256(token) & expiresAt > now
    API->>DB: Set emailVerified=true, clear tokenHash
    API-->>FE: 200 Email verified (no session auto-created)
```

### 2.2 Login & Unrecognized-Device Email OTP

```mermaid
flowchart TD
    A["POST /api/auth/login"] --> B{"Valid Argon2id password?"}
    B -- No --> C["401 Invalid email or password"]
    B -- Yes --> D{"Account active & emailVerified?"}
    D -- No --> E["403 Account disabled or unverified"]
    D -- Yes --> F{"Valid trusted-device cookie in DB?"}
    F -- Yes --> G["Regenerate session ID + save MongoDB session"]
    G --> H["200 Authenticated user + fresh CSRF token"]
    F -- No --> I["Generate 6-digit OTP + Argon2id hash"]
    I --> J["Store PendingDeviceVerification (5 min TTL)"]
    J --> K["Send OTP via Nodemailer + set HttpOnly challenge cookie"]
    K --> L["200 requiresDeviceVerification: true"]
    L --> M["POST /api/auth/verify-device (otp, trustDevice)"]
    M --> N{"Challenge valid, unconsumed, attempts < 5, OTP matches?"}
    N -- No --> O["Increment attempts / 401 or 429"]
    N -- Yes --> P["Atomically mark challenge consumedAt"]
    P --> Q["Regenerate session ID + optional TrustedDevice cookie"]
    Q --> R["200 Authenticated user + fresh CSRF token"]
```

### 2.3 Password Reset & Credential Revocation

```mermaid
sequenceDiagram
    participant U as User Browser
    participant API as Express Auth API
    participant DB as MongoDB
    participant SMTP as Nodemailer SMTP

    U->>API: POST /api/auth/forgot-password (email)
    API->>DB: Store SHA-256(resetToken) + 30m expiresAt if active
    API->>SMTP: Send /reset-password?token=rawToken
    API-->>U: 200 Generic non-enumerating response
    U->>API: POST /api/auth/reset-password (token, newPassword)
    API->>DB: Match tokenHash & expiresAt > now
    API->>DB: Update passwordHash (Argon2id), passwordChangedAt=now, clear token
    API->>DB: Delete all User sessions & revoke all TrustedDevices
    API->>SMTP: Best-effort password-changed security notice
    API-->>U: 200 Password updated (user must sign in again)
```

---

## 3. Session Lifecycle & Cookie Configuration

| Cookie | Production Name | Dev Name | HttpOnly | SameSite | Secure | Purpose |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| Session ID | `__Host-dep.sid` | `dep.sid` | Yes | `lax` | Prod only | References MongoDB session record |
| CSRF Secret Cookie | `__Host-dep.csrf` | `dep.csrf` | Yes | `lax` | Prod only | `csrf-csrf` double-submit HMAC cookie |
| Pre-Auth CSRF Context | `__Host-dep.csrf_ctx` | `dep.csrf_ctx` | Yes | `lax` | Prod only | Binds pre-login CSRF tokens without empty DB sessions |
| Trusted Device | `__Host-dep.td` | `dep.td` | Yes | `lax` | Prod only | High-entropy random token hashed in `TrustedDevice` |
| Pending Device Challenge | `__Host-dep.pd` | `dep.pd` | Yes | `lax` | Prod only | Binds 5-minute OTP challenge to login attempt |

- **Session Store:** `connect-mongo` (`stringify: false`) stores session objects directly in the MongoDB `sessions` collection, keyed by Express `sessionID` and tagged with a public UUID (`sessionPublicId`) so API responses never expose raw session cookies or `_id` values.
- **Session Fixation Defense:** `req.session.regenerate(...)` runs on every successful sign-in and new-device verification before storing `userId`.
- **Staleness Defense:** `requireAuth` checks both session presence in MongoDB and `session.authenticatedAt >= user.passwordChangedAt`.

---

## 4. Database Models (`backend/models/`)

1. **`User` (`users` collection):** `name`, `email` (unique lowercase index), `passwordHash` (`select: false`), `emailVerified`, `emailVerificationTokenHash` (`select: false`), `emailVerificationExpiresAt`, `passwordResetTokenHash` (`select: false`), `passwordResetExpiresAt`, `passwordChangedAt`, `accountStatus` (`"active"` | `"disabled"`), timestamps.
2. **`TrustedDevice` (`trusteddevices` collection):** `userId`, `deviceTokenHash` (`unique`, `select: false`), `deviceName`, `userAgent`, `ipAddress`, `lastUsedAt`, `expiresAt` (TTL index + app logic check), `revokedAt`, timestamps.
3. **`PendingDeviceVerification` (`pendingdeviceverifications` collection):** `userId`, `challengeTokenHash` (`unique`), `otpHash` (Argon2id), `attempts`, `maxAttempts` (`5`), `resendCount`, `lastSentAt`, `userAgent`, `ipAddress`, `expiresAt` (5-min TTL index + app logic check), `consumedAt`, timestamps.
4. **`sessions` collection (`connect-mongo`):** Stores `{ _id, expires, session: { cookie, userId, sessionPublicId, authenticatedAt, createdAt, lastActivityAt, deviceName, userAgent, ipAddress } }`.

---

## 5. API Endpoints Summary

### Authentication (`/api/auth`)
- `GET /api/auth/csrf-token` — Issues CSRF token & HttpOnly CSRF binding cookies
- `POST /api/auth/register` — Account creation + verification email (rate-limited, CSRF)
- `POST /api/auth/verify-email` — Consumes verification token (rate-limited, CSRF)
- `POST /api/auth/resend-verification` — Sends fresh verification link (rate-limited, CSRF)
- `POST /api/auth/login` — Verifies credentials; creates session if trusted device, else starts 5m OTP challenge (rate-limited, CSRF)
- `POST /api/auth/verify-device` — Verifies 6-digit OTP; establishes session + optional trusted-device cookie (rate-limited, CSRF)
- `POST /api/auth/resend-device-otp` — Rotates & resends OTP for active challenge (rate-limited, CSRF)
- `POST /api/auth/logout` — Destroys server session & clears session cookie (CSRF)
- `GET /api/auth/me` — Returns safe user object (`401` if unauthenticated)
- `POST /api/auth/forgot-password` — Issues single-use password reset link (rate-limited, CSRF)
- `POST /api/auth/reset-password` — Updates Argon2id hash & revokes all sessions/trusted devices (rate-limited, CSRF)

### Session & Device Security (`/api/security`, Authenticated)
- `GET /api/security/sessions` — Lists user's active sessions with `isCurrent` flag
- `DELETE /api/security/sessions/:sessionId` — Revokes one session owned by current user (CSRF)
- `DELETE /api/security/sessions` — Revokes all sessions owned by current user (CSRF)
- `GET /api/security/devices` — Lists user's active trusted devices with `isCurrent` flag
- `DELETE /api/security/devices/:deviceId` — Revokes trusted-device credential (CSRF)

---

## 6. Environment & Email Configuration

Configure `backend/.env` (never commit `.env` files):

```env
PORT=5000
NODE_ENV=development
MONGODB_URI=mongodb://127.0.0.1:27017/digital_estate_planner
FRONTEND_URL=http://localhost:5173
SESSION_SECRET=replace-with-64-plus-hex-characters
SESSION_MAX_AGE=86400000
DEVICE_TRUST_MAX_AGE=2592000000

SMTP_HOST=smtp.example.com
SMTP_PORT=587
SMTP_SECURE=false
SMTP_USER=your-smtp-username
SMTP_PASS=your-smtp-password
EMAIL_FROM="Digital Estate Planner <no-reply@example.com>"
```

- If SMTP settings are missing, email-sending endpoints explicitly return HTTP `503` (`EMAIL_NOT_CONFIGURED`) instead of simulating fake delivery.
- For local testing without an external mailbox, Mailpit, Mailtrap, or Ethereal SMTP works directly with `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, and `SMTP_PASS`.

---

## 7. Security Decisions & Known Limitations

- **Why Argon2id for passwords & OTPs:** Memory-hard hashing (`64 MiB`, `3` iterations) resists GPU brute-forcing and uses unique per-secret CSPRNG salts.
- **Why Server-Side Sessions over LocalStorage JWTs:** Session identifiers remain exclusively inside `HttpOnly` cookies, allowing instant single-session or global revocation and immunity from `localStorage` XSS exfiltration.
- **Why Trusted-Device Cookies Instead of User-Agent Matching:** User-Agent strings are trivially spoofable; trusted status relies on a 256-bit random token stored `HttpOnly` and hashed via SHA-256 in MongoDB.
- **Known Limitations (Current Phase):**
  - Requires working SMTP credentials for registration verification, unrecognized-device OTP, and password reset delivery.
  - Rate limiters use in-memory `express-rate-limit` counters per Express instance; multi-instance horizontal scaling in future production deployments should attach a shared Redis store.
  - `AuditLogs` persistence, WebAuthn passkeys, and 6-digit PIN App Lock are intentionally deferred to future phases.

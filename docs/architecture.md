# System Architecture — Digital Estate Planner (Phase 3)

> **Status Notice:** Phases 1, 2, and 3 (monorepo foundation, MongoDB connectivity, authentication, email verification, server-side sessions, new-device OTP, security management, and backend-enforced App Lock with WebAuthn passkeys & 6-digit Argon2id PIN) are implemented. Phases 4–5 (Digital Asset Vault, AES-256-GCM encryption, Trusted Contacts, Shamir's Secret Sharing, Dead-Man's Switch, and Emergency Release) remain planned future phases.

## 1. High-Level Overview

**Digital Estate Planner** is structured as a decoupled JavaScript monorepo containing a React Single Page Application (`frontend/`) and a Node.js/Express REST API (`backend/`) backed by MongoDB (`Mongoose` + `connect-mongo`).

```text
+-----------------------------------+        HTTPS / REST (JSON)        +-----------------------------------+
|          Frontend (SPA)           |  -------------------------------> |          Backend (API)            |
|  React 19 + Vite + Tailwind CSS   |   Credentialed CORS + CSRF        |   Express 5 + Helmet + Argon2id   |
|  AuthContext + AppLockContext     |   + X-App-Unlock-Token (RAM only) |   SimpleWebAuthn v14 + Sessions   |
|  @simplewebauthn/browser + Axios  | <-------------------------------  |   requireAuth + requireAppUnlock  |
+-----------------------------------+        HttpOnly Cookies           +-----------------+-----------------+
                                                                                          |
                                                                      +-------------------+-------------------+
                                                                      |                                       |
                                                                      v                                       v
                                                        +---------------------------+           +---------------------------+
                                                        |    MongoDB (Mongoose)     |           |      Nodemailer SMTP      |
                                                        | Users, TrustedDevices,    |           | Verification, Device OTP, |
                                                        | PendingVerifs, sessions,  |           | Reset & Security Alerts   |
                                                        | AppLockSettings,          |           +---------------------------+
                                                        | PasskeyCredentials,       |
                                                        | WebAuthnChallenges,       |
                                                        | AppUnlockGrants           |
                                                        +---------------------------+
```

## 2. Monorepo Structure

```text
digital_estate_locker/
├── frontend/
│   ├── public/               # Static assets
│   └── src/
│       ├── assets/           # Future media assets
│       ├── components/       # Navbar, Footer, ApiHealthCard, PasswordField, ConfirmDialog, StatusAlert, AppLockGate, AppLockScreen
│       ├── context/          # AuthContext (GET /api/auth/me), AppLockContext (in-memory X-App-Unlock-Token + inactivity/lock sync)
│       ├── hooks/            # useApiHealth, useAuth, useAppLock
│       ├── layouts/          # MainLayout
│       ├── pages/            # Landing, Register, Login, VerifyEmail, VerifyDevice, Forgot/ResetPassword, Dashboard, Security, AppLockSettings, Sessions, Devices
│       ├── routes/           # AppRoutes, ProtectedRoute, PublicOnlyRoute
│       ├── services/         # Axios apiClient (+ CSRF + X-App-Unlock-Token interceptors), authService, appLockService, securityService, healthService
│       └── utils/            # validation, dateFormat, estatePreviewData
│
├── backend/
│   ├── config/               # env.js, db.js, security.js (incl. WebAuthn RP ID & App Lock timeouts)
│   ├── controllers/          # healthController.js, authController.js, securityController.js, appLockController.js
│   ├── middleware/           # requireAuth, requireRecentAuth, requireAppUnlock, requireDatabase, csrfMiddleware, rateLimiters, validateRequest, errorHandler, notFound
│   ├── models/               # User.js, TrustedDevice.js, PendingDeviceVerification.js, AppLockSettings.js, PasskeyCredential.js, WebAuthnChallenge.js, AppUnlockGrant.js
│   ├── routes/               # healthRoutes.js, authRoutes.js, securityRoutes.js, appLockRoutes.js
│   ├── services/             # passwordService.js, emailService.js, sessionService.js, deviceService.js, appLockService.js, webauthnService.js
│   ├── utils/                # AppError.js, crypto.js, deviceParser.js, emailTemplates.js, validators.js, authValidators.js, appLockValidators.js
│   ├── tests/                # Automated integration suites (phase2.test.js, phase3.test.js)
│   └── jobs/                 # Background schedulers (future Dead-Man's Switch phase)
│
├── docs/
│   ├── architecture.md
│   ├── database-schema.md
│   ├── security-design.md
│   ├── phase-2-authentication.md
│   └── phase-3-app-lock.md
├── .gitignore
├── package.json
└── README.md
```

## 3. Frontend Architecture (`frontend/`)

- **Session Authority (`src/context/AuthContext.jsx`):** Queries `GET /api/auth/me` and initializes CSRF tokens (`GET /api/auth/csrf-token`) on mount. Never stores passwords, OTPs, reset tokens, unlock tokens, or session IDs in `localStorage` or `sessionStorage`.
- **In-Memory App Lock Layer (`src/context/AppLockContext.jsx`, `AppLockGate.jsx`, `AppLockScreen.jsx`):** Starts locked on every fresh load, reload, or new tab whenever App Lock is enabled; stores `inMemoryUnlockToken` only inside JS memory (`services/api.js`); enforces 5-minute foreground/background inactivity using real wall-clock elapsed checks across `visibilitychange`/`focus` + DOM events; broadcasts cross-tab manual locks via zero-secret `BroadcastChannel("dep_app_lock")`.
- **Credentialed Axios Client (`src/services/api.js`):** Configured with `withCredentials: true`, attaches `X-CSRF-Token` on mutations and `X-App-Unlock-Token` when unlocked, and separates `401 APP_LOCK_REQUIRED` (locks UI while preserving Phase 2 session) from `401 UNAUTHENTICATED`/`SESSION_INVALIDATED` (clears session auth).
- **Route Protection (`ProtectedRoute`, `AppLockGate`, `PublicOnlyRoute`):** Prevents protected UI components from mounting or flashing before App Lock posture is verified and unlocked, while backend endpoints independently enforce session authentication and unlock tokens.

## 4. Backend Architecture (`backend/`)

- **Factory Pattern (`app.js`):** `createApp({ sessionStore, rateLimitOverrides })` configures Helmet, credentialed CORS restricted to `FRONTEND_URL` (`allowedHeaders: ["Content-Type", "X-CSRF-Token", "X-App-Unlock-Token"]`), `cookie-parser`, Origin validation, MongoDB-backed `express-session` (`connect-mongo`), `csrf-csrf` double-submit CSRF protection, route rate limiters, Phase 2 auth routes, and Phase 3 `/api/app-lock` routes.
- **Bootstrap (`server.js`):** Connects MongoDB, creates `sessions` collection indexes, mounts `MongoStore`, and starts HTTP server with graceful shutdown.
- **Phase Specifications:** See [phase-2-authentication.md](phase-2-authentication.md) and [phase-3-app-lock.md](phase-3-app-lock.md).

## 5. Planned Future Phases (Not Yet Implemented)

- **Phase 4 (Vault, Trusted Contacts & Shamir Recovery):** AES-256-GCM encrypted `DigitalAssets`, `TrustedContacts` verification, and `KeyShares` via Shamir's Secret Sharing.
- **Phase 5 (Dead-Man's Switch & Inheritance):** Scheduled `CheckIns` jobs, cooling-off vetoes, and `EmergencyCases` quorum release.

# System Architecture — Digital Estate Planner (Phase 2)

> **Status Notice:** Phases 1 and 2 (monorepo foundation, MongoDB connectivity, authentication, email verification, server-side sessions, new-device OTP, and security management) are implemented. Phases 3–5 remain planned architecture.

## 1. High-Level Overview

**Digital Estate Planner** is structured as a decoupled JavaScript monorepo containing a React Single Page Application (`frontend/`) and a Node.js/Express REST API (`backend/`) backed by MongoDB (`Mongoose` + `connect-mongo`).

```text
+-----------------------------------+        HTTPS / REST (JSON)        +-----------------------------------+
|          Frontend (SPA)           |  -------------------------------> |          Backend (API)            |
|  React 19 + Vite + Tailwind CSS   |   Credentialed CORS + CSRF        |   Express 5 + Helmet + Argon2id   |
|  React Router + AuthContext/Axios | <-------------------------------  |   express-session + Rate Limits   |
+-----------------------------------+        HttpOnly Cookies           +-----------------+-----------------+
                                                                                          |
                                                                      +-------------------+-------------------+
                                                                      |                                       |
                                                                      v                                       v
                                                        +---------------------------+           +---------------------------+
                                                        |    MongoDB (Mongoose)     |           |      Nodemailer SMTP      |
                                                        | Users, TrustedDevices,    |           | Verification, Device OTP, |
                                                        | PendingVerifs, sessions   |           | Reset & Security Alerts   |
                                                        +---------------------------+           +---------------------------+
```

## 2. Monorepo Structure

```text
digital_estate_locker/
├── frontend/
│   ├── public/               # Static assets
│   └── src/
│       ├── assets/           # Future media assets
│       ├── components/       # Navbar, Footer, ApiHealthCard, PasswordField, ConfirmDialog, StatusAlert
│       ├── context/          # AuthContext (backed by GET /api/auth/me)
│       ├── hooks/            # useApiHealth, useAuth
│       ├── layouts/          # MainLayout
│       ├── pages/            # Landing, Register, Login, VerifyEmail, VerifyDevice, Forgot/ResetPassword, Dashboard, Security, Sessions, Devices
│       ├── routes/           # AppRoutes, ProtectedRoute, PublicOnlyRoute
│       ├── services/         # Axios apiClient (+ CSRF interceptor), authService, securityService, healthService
│       └── utils/            # validation, dateFormat, estatePreviewData
│
├── backend/
│   ├── config/               # env.js, db.js, security.js
│   ├── controllers/          # healthController.js, authController.js, securityController.js
│   ├── middleware/           # requireAuth, requireDatabase, csrfMiddleware, rateLimiters, validateRequest, errorHandler, notFound
│   ├── models/               # User.js, TrustedDevice.js, PendingDeviceVerification.js
│   ├── routes/               # healthRoutes.js, authRoutes.js, securityRoutes.js
│   ├── services/             # passwordService.js, emailService.js, sessionService.js, deviceService.js
│   ├── utils/                # AppError.js, crypto.js, deviceParser.js, emailTemplates.js, validators.js, authValidators.js
│   ├── tests/                # Automated integration tests (Phase 2 suite)
│   └── jobs/                 # Background schedulers (Phase 5)
│
├── docs/
│   ├── architecture.md
│   ├── database-schema.md
│   ├── security-design.md
│   └── phase-2-authentication.md
├── .gitignore
├── package.json
└── README.md
```

## 3. Frontend Architecture (`frontend/`)

- **Session Authority (`src/context/AuthContext.jsx`):** Queries `GET /api/auth/me` and initializes CSRF tokens (`GET /api/auth/csrf-token`) on mount. Never stores passwords, OTPs, reset tokens, or session IDs in `localStorage` or `sessionStorage`.
- **Credentialed Axios Client (`src/services/api.js`):** Configured with `withCredentials: true`, an in-memory CSRF token cache attaching `X-CSRF-Token` on mutations, and automatic single retry on `EBADCSRFTOKEN` refresh.
- **Route Protection (`ProtectedRoute`, `PublicOnlyRoute`):** Provides UX routing guards around `/dashboard`, `/security`, `/security/sessions`, and `/security/devices`, while backend endpoints independently enforce session authentication.

## 4. Backend Architecture (`backend/`)

- **Factory Pattern (`app.js`):** `createApp({ sessionStore, rateLimitOverrides })` configures Helmet, credentialed CORS restricted to `FRONTEND_URL`, `cookie-parser`, Origin validation, MongoDB-backed `express-session` (`connect-mongo`), `csrf-csrf` double-submit CSRF protection, route rate limiters, and error handling.
- **Bootstrap (`server.js`):** Connects MongoDB, creates `sessions` collection indexes, mounts `MongoStore`, and starts HTTP server with graceful shutdown.
- **Full Phase 2 Specification:** See [phase-2-authentication.md](phase-2-authentication.md).

## 5. Planned Future Phases (Not Yet Implemented)

- **Phase 3 (Vault & App Lock):** AES-256-GCM encrypted `DigitalAssets`, `AppLockSettings` (6-digit PIN), and WebAuthn/Passkeys.
- **Phase 4 (Trusted Contacts & Recovery):** `TrustedContacts` verification and `KeyShares` via Shamir's Secret Sharing.
- **Phase 5 (Dead-Man's Switch & Inheritance):** Scheduled `CheckIns` jobs, cooling-off vetoes, and `EmergencyCases` quorum release.

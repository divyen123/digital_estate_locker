# System Architecture — Digital Estate Planner (Phase 4)

> **Status Notice:** Phases 1, 2, 3, and 4 (monorepo foundation, MongoDB connectivity, authentication, email verification, server-side sessions, new-device OTP, security management, backend-enforced App Lock with WebAuthn passkeys & 6-digit Argon2id PIN, and the client-side encrypted Digital Asset Vault with AES-256-GCM & private encrypted document storage) are implemented. Future phases (Trusted Contacts, Shamir's Secret Sharing, Dead-Man's Switch, and Emergency Release) remain unimplemented and planned.

## 1. High-Level Overview

**Digital Estate Planner** is structured as a decoupled JavaScript monorepo containing a React Single Page Application (`frontend/`) and a Node.js/Express REST API (`backend/`) backed by MongoDB (`Mongoose` + `connect-mongo`) and private ciphertext file storage.

```text
+-----------------------------------+        HTTPS / REST (JSON + Blob)   +-----------------------------------+
|          Frontend (SPA)           |  -------------------------------> |          Backend (API)            |
|  React 19 + Vite + Tailwind CSS   |   Credentialed CORS + CSRF        |   Express 5 + Helmet + Argon2id   |
|  AuthContext + AppLockContext     |   + X-App-Unlock-Token (RAM only) |   SimpleWebAuthn v14 + Multer v2  |
|  VaultContext (Web Crypto +       | <-------------------------------  |   requireAuth + requireVaultUnlock|
|  hash-wasm Argon2id in RAM)       |   HttpOnly Cookies + Ciphertext   |   Zero-plaintext Vault/Asset APIs |
+-----------------------------------+                                   +-----------------+-----------------+
                                                                                          |
                                                      +-----------------------------------+-----------------------------------+
                                                      |                                   |                                   |
                                                      v                                   v                                   v
                                        +---------------------------+       +---------------------------+       +---------------------------+
                                        |    MongoDB (Mongoose)     |       |   Private Vault Storage   |       |      Nodemailer SMTP      |
                                        | Users, Sessions, Locks,   |       | Local Ciphertext Adapter  |       | Verification, Device OTP, |
                                        | Vaults (wrapped VMK),     |       | (randomized <userId>/hex  |       | Reset & Security Alerts   |
                                        | DigitalAssets, VaultFiles |       | .enc blobs, non-public)   |       +---------------------------+
                                        +---------------------------+       +---------------------------+
```

## 2. Monorepo Structure

```text
digital_estate_locker/
├── frontend/
│   ├── public/               # Static assets
│   └── src/
│       ├── assets/           # Future media assets
│       ├── components/       # Navbar, Footer, ApiHealthCard, PasswordField, ConfirmDialog, StatusAlert, AppLockGate, AppLockScreen, VaultSetupCard, VaultUnlockCard, VaultAccessGate
│       ├── context/          # AuthContext, AppLockContext, VaultContext (RAM-only VMK & decrypted state cache)
│       ├── hooks/            # useApiHealth, useAuth, useAppLock, useVault
│       ├── layouts/          # MainLayout
│       ├── pages/            # Landing, Register, Login, VerifyEmail, VerifyDevice, Forgot/ResetPassword, Dashboard, Security, AppLockSettings, Sessions, Devices, VaultDashboard, AssetForm, AssetDetail, VaultSettings
│       ├── routes/           # AppRoutes, ProtectedRoute, PublicOnlyRoute
│       ├── services/         # apiClient, authService, appLockService, securityService, healthService, vaultKeyService, vaultCryptoService, vaultUnlockService, vaultApiService
│       └── utils/            # validation, dateFormat, estatePreviewData, vaultCategories
│
├── backend/
│   ├── config/               # env.js, db.js, security.js (WebAuthn RP ID, App Lock timeouts, Vault file size & MIME caps)
│   ├── controllers/          # healthController.js, authController.js, securityController.js, appLockController.js, vaultController.js, assetController.js
│   ├── middleware/           # requireAuth, requireRecentAuth, requireAppUnlock (incl. requireVaultUnlock), requireDatabase, csrfMiddleware, rateLimiters, validateRequest, errorHandler, notFound
│   ├── models/               # User.js, TrustedDevice.js, PendingDeviceVerification.js, AppLockSettings.js, PasskeyCredential.js, WebAuthnChallenge.js, AppUnlockGrant.js, Vault.js, DigitalAsset.js, VaultFile.js
│   ├── routes/               # healthRoutes.js, authRoutes.js, securityRoutes.js, appLockRoutes.js, vaultRoutes.js, assetRoutes.js
│   ├── services/             # passwordService.js, emailService.js, sessionService.js, deviceService.js, appLockService.js, webauthnService.js, vaultStorageService.js
│   ├── storage/              # Private ciphertext object store (gitignored; isolated per-user directories)
│   ├── utils/                # AppError.js, crypto.js, deviceParser.js, emailTemplates.js, validators.js, authValidators.js, appLockValidators.js, vaultValidators.js
│   ├── tests/                # Automated integration suites (phase2.test.js, phase3.test.js, phase4.test.js)
│   └── jobs/                 # Background schedulers (future Dead-Man's Switch phase)
│
├── docs/
│   ├── architecture.md
│   ├── database-schema.md
│   ├── security-design.md
│   ├── phase-2-authentication.md
│   ├── phase-3-app-lock.md
│   └── phase-4-digital-asset-vault.md
├── .gitignore
├── package.json
└── README.md
```

## 3. Frontend Architecture (`frontend/`)

- **Session Authority (`src/context/AuthContext.jsx`):** Queries `GET /api/auth/me` and initializes CSRF tokens (`GET /api/auth/csrf-token`) on mount. Never stores passwords, OTPs, reset tokens, unlock tokens, VMKs, or session IDs in `localStorage` or `sessionStorage`.
- **In-Memory App Lock Layer (`src/context/AppLockContext.jsx`, `AppLockGate.jsx`, `AppLockScreen.jsx`):** Starts locked on every fresh load, reload, or new tab whenever App Lock is enabled; stores `inMemoryUnlockToken` only inside JS memory (`services/api.js`); enforces 5-minute foreground/background inactivity using real wall-clock elapsed checks across `visibilitychange`/`focus` + DOM events; broadcasts cross-tab manual locks via zero-secret `BroadcastChannel("dep_app_lock")`.
- **Client-Side Zero-Plaintext Vault (`src/context/VaultContext.jsx`, `vaultKeyService.js`, `vaultCryptoService.js`, `vaultUnlockService.js`):** Generates a random 256-bit Vault Master Key (`VMK`) in Web Crypto, wraps it with a non-extractable AES-256-GCM wrapping key derived from a separate Vault Passphrase using WASM `argon2id` (`hash-wasm`), and encrypts every asset title, JSON category payload, filename, and document byte array before leaving the browser. The VMK and decrypted asset cache exist strictly in React memory (`useRef`/state) and are purged + Object URLs revoked immediately upon Vault lock, App Lock activation, refresh, or logout.
- **Credentialed Axios Client (`src/services/api.js`):** Configured with `withCredentials: true`, attaches `X-CSRF-Token` on mutations and `X-App-Unlock-Token` when unlocked, and separates `401 APP_LOCK_REQUIRED` (locks App Lock and purges Vault RAM state while preserving Phase 2 session) from `401 UNAUTHENTICATED`/`SESSION_INVALIDATED` (clears session auth and Vault RAM state).
- **Route Protection (`ProtectedRoute`, `AppLockGate`, `VaultAccessGate`, `PublicOnlyRoute`):** Prevents protected UI components from mounting or flashing before App Lock and Vault states are verified and unlocked, while backend endpoints independently enforce session authentication, App Lock status, unlock tokens, and owner isolation.

## 4. Backend Architecture (`backend/`)

- **Factory Pattern (`app.js`):** `createApp({ sessionStore, rateLimitOverrides, vaultStorage })` configures Helmet, credentialed CORS restricted to `FRONTEND_URL` (`allowedHeaders: ["Content-Type", "X-CSRF-Token", "X-App-Unlock-Token"]`, `exposedHeaders` for file decryption metadata), `cookie-parser`, Origin validation, MongoDB-backed `express-session` (`connect-mongo`), `csrf-csrf` double-submit CSRF protection, route rate limiters, Phase 2 auth routes, Phase 3 `/api/app-lock` routes, and Phase 4 `/api/vault` + `/api/assets` routes.
- **Server-Blind Ciphertext Store (`vaultController.js`, `assetController.js`, `vaultStorageService.js`):** Issues HMAC-signed pre-allocated ObjectIds (`assetId`, `fileId`) so clients bind Web Crypto AAD to authoritative server IDs before encryption, persists wrapped envelopes and ciphertext without decryption keys, isolates private encrypted blobs via `multer` memory buffering + randomized non-public `VaultStorage` paths, and enforces `requireAuth` + `requireVaultUnlock` (`AppLockSettings.enabled === true` + valid `AppUnlockGrant`) across all vault/asset endpoints.
- **Bootstrap (`server.js`):** Connects MongoDB, creates `sessions` collection indexes, mounts `MongoStore`, configures local vault storage directory, and starts HTTP server with graceful shutdown.
- **Phase Specifications:** See [phase-2-authentication.md](phase-2-authentication.md), [phase-3-app-lock.md](phase-3-app-lock.md), and [phase-4-digital-asset-vault.md](phase-4-digital-asset-vault.md).

## 5. Planned Future Phases (Not Yet Implemented)

- **Phase 5 (Trusted Contacts & Shamir Recovery):** Designated `TrustedContacts` verification and `KeyShares` via Shamir's Secret Sharing (`t`-of-`n` threshold wrapping/recovery of the existing Phase 4 VMK).
- **Future Dead-Man's Switch & Inheritance:** Scheduled `CheckIns` jobs, cooling-off vetoes, and `EmergencyCases` quorum release.

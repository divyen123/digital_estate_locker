# System Architecture — Digital Estate Planner (Phase 6)

> **Status Notice:** Phases 1–6 (monorepo foundation, MongoDB connectivity, authentication, email verification, server-side sessions, new-device OTP, security management, backend-enforced App Lock with WebAuthn passkeys & 6-digit Argon2id PIN, client-side AES-256-GCM Digital Asset Vault & encrypted document storage, Trusted Contacts with recipient ECDH P-256 PKI & Shamir's Secret Sharing, and Dead-Man's Switch periodic check-ins with controlled emergency reviews) are implemented. Future phases (quorum incapacity/death verification, cooling-off release gates, and automated emergency Shamir key reconstruction & release) remain unimplemented and planned.

## 1. High-Level Overview

**Digital Estate Planner** is structured as a decoupled JavaScript monorepo containing a React Single Page Application (`frontend/`) and a Node.js/Express REST API (`backend/`) backed by MongoDB (`Mongoose` + `connect-mongo`) and private ciphertext file storage.

```text
+-----------------------------------+        HTTPS / REST (JSON + Blob)   +-----------------------------------+
|          Frontend (SPA)           |  -------------------------------> |          Backend (API)            |
|  React 19 + Vite + Tailwind CSS   |   Credentialed CORS + CSRF        |   Express 5 + Helmet + Argon2id   |
|  AuthContext + AppLockContext     |   + X-App-Unlock-Token (RAM only) |   SimpleWebAuthn v14 + Multer v2  |
|  VaultContext (Web Crypto +       | <-------------------------------  |   + Dead-Man's Switch Scheduler   |
|  hash-wasm + shamir-secret-sharing|   HttpOnly Cookies + Ciphertext   |   Contacts, PKI, CheckIns & Review|
+-----------------------------------+                                   +-----------------+-----------------+
                                                                                          |
                                                      +-----------------------------------+-----------------------------------+
                                                      |                                   |                                   |
                                                      v                                   v                                   v
                                        +---------------------------+       +---------------------------+       +---------------------------+
                                        |    MongoDB (Mongoose)     |       |   Private Vault Storage   |       |      Nodemailer SMTP      |
                                        | Users, Sessions, Locks,   |       | Local Ciphertext Adapter  |       | Verification, Device OTP, |
                                        | Vaults, Assets, Contacts, |       | (randomized <userId>/hex  |       | Reset, Trusted Contacts,  |
                                        | ShareSets, CheckIns, Revs |       | .enc blobs, non-public)   |       | Check-In & Review Alerts  |
                                        +---------------------------+       +---------------------------+       +---------------------------+
```

## 2. Monorepo Structure

```text
digital_estate_locker/
├── frontend/
│   ├── public/               # Static assets
│   └── src/
│       ├── assets/           # Future media assets
│       ├── components/       # Navbar, Footer, ApiHealthCard, PasswordField, ConfirmDialog, StatusAlert, RecentAuthCard, AppLock*, Vault*, InviteContactPanel, RecipientKeyCard, DeadMansSwitchDashboardCard
│       ├── context/          # AuthContext, AppLockContext, VaultContext (RAM-only VMK & decrypted state cache)
│       ├── hooks/            # useApiHealth, useAuth, useAppLock, useVault
│       ├── layouts/          # MainLayout
│       ├── pages/            # Landing, Register, Login, VerifyEmail, VerifyDevice, Forgot/ResetPassword, Dashboard, Security, AppLockSettings, Sessions, Devices, Vault*, Asset*, TrustedContacts, InviteContact, ContactDetail, InvitationResponse, RecipientKey, RecoverySharing, DeadMansSwitch, EmergencyReviews, EmergencyReviewDetail
│       ├── routes/           # AppRoutes, ProtectedRoute, PublicOnlyRoute
│       ├── services/         # apiClient, authService, appLockService, securityService, healthService, vault*Service, recipientKeyService, shamirShareService, trustedContactsApiService, deadMansSwitchApiService
│       └── utils/            # validation, dateFormat, estatePreviewData, vaultCategories, trustedContactRoles
│
├── backend/
│   ├── config/               # env.js, db.js, security.js (WebAuthn, App Lock, Vault storage, Phase 5 invitation & threshold bounds, Phase 6 check-in & scheduler config)
│   ├── controllers/          # healthController, authController, securityController, appLockController, vaultController, assetController, trustedContactController, recipientKeyController, recoveryController, deadMansSwitchController, emergencyReviewController
│   ├── middleware/           # requireAuth, requireRecentAuth, requireAppUnlock (incl. requireVaultUnlock), requireDatabase, csrfMiddleware, rateLimiters, validateRequest, errorHandler, notFound
│   ├── models/               # User, TrustedDevice, PendingDeviceVerification, AppLockSettings, PasskeyCredential, WebAuthnChallenge, AppUnlockGrant, Vault, DigitalAsset, VaultFile, ContactInvitation, TrustedContact, RecipientPublicKey, RecipientKeyChallenge, RecoveryConfiguration, KeyShareSet, EncryptedKeyShare, TrustedContactAuditLog, DeadMansSwitchConfiguration, CheckInEvent, MissedCheckInEvent, EmergencyReview, EmergencyReviewResponse, NotificationDeliveryRecord
│   ├── routes/               # healthRoutes, authRoutes, securityRoutes, appLockRoutes, vaultRoutes, assetRoutes, trustedContactRoutes, recipientKeyRoutes, recoveryRoutes, deadMansSwitchRoutes, emergencyReviewRoutes
│   ├── services/             # passwordService, emailService, sessionService, deviceService, appLockService, webauthnService, vaultStorageService, phase5LifecycleService, auditLogService, deadMansSwitchService, deadMansSwitchNotificationService, deadMansSwitchSchedulerService
│   ├── storage/              # Private ciphertext object store (gitignored; isolated per-user directories)
│   ├── utils/                # AppError, crypto, deviceParser, emailTemplates, validators, authValidators, appLockValidators, vaultValidators, phase5Validators, phase6Validators
│   ├── tests/                # Automated integration suites (phase2.test.js, phase3.test.js, phase4.test.js, phase5.test.js, phase6.test.js)
│   └── jobs/                 # Background schedulers (deadMansSwitchScheduler.js)
│
├── docs/
│   ├── architecture.md
│   ├── database-schema.md
│   ├── security-design.md
│   ├── phase-2-authentication.md
│   ├── phase-3-app-lock.md
│   ├── phase-4-digital-asset-vault.md
│   ├── phase-5-trusted-contacts-key-sharing.md
│   └── phase-6-dead-mans-switch-check-ins.md
├── .gitignore
├── package.json
└── README.md
```

## 3. Frontend Architecture (`frontend/`)

- **Session Authority (`src/context/AuthContext.jsx`):** Queries `GET /api/auth/me` and initializes CSRF tokens (`GET /api/auth/csrf-token`) on mount. Never stores passwords, OTPs, reset tokens, unlock tokens, VMKs, Shamir shares, private keys, or session IDs in `localStorage` or `sessionStorage`.
- **In-Memory App Lock Layer (`src/context/AppLockContext.jsx`, `AppLockGate.jsx`, `AppLockScreen.jsx`):** Starts locked on every fresh load, reload, or new tab whenever App Lock is enabled; stores `inMemoryUnlockToken` only inside JS memory (`services/api.js`); enforces 5-minute foreground/background inactivity using real wall-clock elapsed checks across `visibilitychange`/`focus` + DOM events; broadcasts cross-tab manual locks via zero-secret `BroadcastChannel("dep_app_lock")`.
- **Client-Side Zero-Plaintext Vault (`src/context/VaultContext.jsx`, `vaultKeyService.js`, `vaultCryptoService.js`, `vaultUnlockService.js`):** Generates a random 256-bit Vault Master Key (`VMK`) in Web Crypto, wraps it with a non-extractable AES-256-GCM wrapping key derived from a separate Vault Passphrase using WASM `argon2id` (`hash-wasm`), and encrypts every asset title, JSON category payload, filename, and document byte array before leaving the browser. The VMK lives solely in module RAM (`vaultUnlockService.js`) paired with `vmkReady` React state and is purged + Object URLs revoked immediately upon Vault lock, App Lock activation, refresh, or logout.
- **Trusted Contacts, Recipient PKI & Shamir Splitting (`recipientKeyService.js`, `shamirShareService.js`, `TrustedContactsPage.jsx`, `RecoverySharingPage.jsx`):** Recipients generate ECDH P-256 keypairs in browser Web Crypto, solve server key-possession challenges locally, and Argon2id-wrap PKCS8 private keys prior to upload. Vault owners split the active RAM VMK client-side using `shamir-secret-sharing` (`split`), encrypt each share per verified `recovery_participant` via ephemeral ECDH P-256 + HKDF-SHA256 + AES-256-GCM with full owner/vault/recipient/keyVersion/shareSet AAD binding, and zero plaintext shares immediately.
- **Credentialed Axios Client (`src/services/api.js`):** Configured with `withCredentials: true`, attaches `X-CSRF-Token` on mutations and `X-App-Unlock-Token` when unlocked, and separates `401 APP_LOCK_REQUIRED` (locks App Lock and purges Vault RAM state while preserving Phase 2 session) from `401 UNAUTHENTICATED`/`SESSION_INVALIDATED` (clears session auth and Vault RAM state).
- **Route Protection (`ProtectedRoute`, `AppLockGate`, `VaultAccessGate`, `PublicOnlyRoute`):** Prevents protected UI components from mounting or flashing before App Lock and Vault states are verified and unlocked, while keeping invitation responses (`/invitations/respond`), recipient key management (`/recovery-key`), and incoming trust views usable for authenticated non-vault-owner contacts.

## 4. Backend Architecture (`backend/`)

- **Factory Pattern (`app.js`):** Configures Helmet, credentialed CORS restricted to `FRONTEND_URL`, `cookie-parser`, Origin validation, MongoDB-backed `express-session` (`connect-mongo`), `csrf-csrf` double-submit CSRF protection, route rate limiters, and Phase 1–6 API routes (`/api/auth`, `/api/security`, `/api/app-lock`, `/api/vault`, `/api/assets`, `/api/trusted-contacts`, `/api/keys`, `/api/recovery`, `/api/dead-mans-switch`, `/api/emergency-reviews`).
- **Server-Blind Store (`vaultController.js`, `assetController.js`, `recipientKeyController.js`, `recoveryController.js`, `trustedContactController.js`):** Issues HMAC-signed pre-allocated IDs (`assetId`, `fileId`, `shareSetId`), verifies ECDH key-possession challenges without touching private keys, enforces strict single-use SHA-256 invitation tokens & email identity checks, isolates owner vs. contact vs. participant permissions strictly on the server, records immutable `TrustedContactAuditLog` rows without secrets, and invalidates dependent share sets whenever participants, roles, recipient keys, or thresholds change.
- **Dead-Man's Switch & Controlled Emergency Review (`deadMansSwitchScheduler.js`, `deadMansSwitchSchedulerService.js`, `deadMansSwitchService.js`, `deadMansSwitchNotificationService.js`):** Executes non-overlapping bounded UTC checks in the background (`DEAD_MANS_SWITCH_POLL_INTERVAL_MS`), sends deduplicated upcoming/missed/grace reminders via `NotificationDeliveryRecord`, escalates expired grace windows to `pending_emergency_review` alerts strictly for eligible emergency contacts without touching vaults, assets, or Shamir shares, and handles owner check-ins/cancellations cleanly.
- **Phase Specifications:** See [phase-2-authentication.md](phase-2-authentication.md), [phase-3-app-lock.md](phase-3-app-lock.md), [phase-4-digital-asset-vault.md](phase-4-digital-asset-vault.md), [phase-5-trusted-contacts-key-sharing.md](phase-5-trusted-contacts-key-sharing.md), and [phase-6-dead-mans-switch-check-ins.md](phase-6-dead-mans-switch-check-ins.md).

## 5. Planned Future Phases (Not Yet Implemented)

- **Future Emergency Key Reconstruction & Inheritance Release:** Death/incapacitation evidence verification, quorum approval ceremonies, mandatory post-quorum cooling-off veto windows, and orchestrated client-side Shamir VMK reconstruction & selective vault release.

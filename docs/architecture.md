# System Architecture — Digital Estate Planner (Phases 1–7)

> **Status Notice:** Phases 1–7 (monorepo foundation, MongoDB connectivity, authentication, email verification, server-side sessions, new-device OTP, security management, backend-enforced App Lock with WebAuthn passkeys & 6-digit Argon2id PIN, client-side AES-256-GCM Digital Asset Vault & encrypted document storage with Per-Asset DEKs, Trusted Contacts with recipient ECDH P-256 PKI & Shamir's Secret Sharing, Dead-Man's Switch periodic check-ins with controlled emergency reviews, and Cryptographically Isolated Emergency Access Policy, Independent Verification, Multi-Party Approval, Waiting Period, & ReleaseKEK Shamir Recovery) are implemented.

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
│       ├── pages/            # Landing, Register, Login, VerifyEmail, VerifyDevice, Forgot/ResetPassword, Dashboard, Security, AppLockSettings, Sessions, Devices, Vault*, Asset*, TrustedContacts, InviteContact, ContactDetail, InvitationResponse, RecipientKey, RecoverySharing, DeadMansSwitch, EmergencyReviews, EmergencyReviewDetail, EmergencyAccessHub, EmergencyAccessSettings, EmergencyAccessDetail
│       ├── routes/           # AppRoutes, ProtectedRoute, PublicOnlyRoute
│       ├── services/         # apiClient, authService, appLockService, securityService, healthService, vault*Service, recipientKeyService, shamirShareService, trustedContactsApiService, deadMansSwitchApiService, emergencyAccessApiService
│       └── utils/            # validation, dateFormat, estatePreviewData, vaultCategories, trustedContactRoles, emergencyAccessUtils
│
├── backend/
│   ├── config/               # env.js, db.js, security.js (WebAuthn, App Lock, Vault storage, Phase 5 invitation & threshold bounds, Phase 6 check-in & scheduler config)
│   ├── controllers/          # healthController, authController, securityController, appLockController, vaultController, vaultMigrationController, assetController, trustedContactController, recipientKeyController, recoveryController, deadMansSwitchController, emergencyReviewController, emergencyAccessController
│   ├── middleware/           # requireAuth, requireRecentAuth, requireAppUnlock (incl. requireVaultUnlock), requireDatabase, csrfMiddleware, rateLimiters, validateRequest, errorHandler, notFound
│   ├── models/               # User, TrustedDevice, PendingDeviceVerification, AppLockSettings, PasskeyCredential, WebAuthnChallenge, AppUnlockGrant, Vault, DigitalAsset, VaultFile, ContactInvitation, TrustedContact, RecipientPublicKey, RecipientKeyChallenge, RecoveryConfiguration, KeyShareSet, EncryptedKeyShare, TrustedContactAuditLog, DeadMansSwitchConfiguration, CheckInEvent, MissedCheckInEvent, EmergencyReview, EmergencyReviewResponse, NotificationDeliveryRecord, EmergencyAccessPolicy, EmergencyAccessRequest, EmergencyAccessDecision, EmergencyShareContribution, EmergencyAssetKeyGrant
│   ├── routes/               # healthRoutes, authRoutes, securityRoutes, appLockRoutes, vaultRoutes, vaultMigrationRoutes, assetRoutes, trustedContactRoutes, recipientKeyRoutes, recoveryRoutes, deadMansSwitchRoutes, emergencyReviewRoutes, emergencyAccessRoutes
│   ├── services/             # passwordService, emailService, sessionService, deviceService, appLockService, webauthnService, vaultStorageService, phase5LifecycleService, auditLogService, deadMansSwitchService, deadMansSwitchNotificationService, deadMansSwitchSchedulerService, emergencyAccessService, emergencyAccessNotificationService
│   ├── storage/              # Private ciphertext object store (gitignored; isolated per-user directories)
│   ├── utils/                # AppError, crypto, deviceParser, emailTemplates, validators, authValidators, appLockValidators, vaultValidators, phase5Validators, phase6Validators, phase7Validators
│   ├── tests/                # Automated integration suites (phase2.test.js, phase3.test.js, phase4.test.js, phase5.test.js, phase6.test.js, phase7.test.js)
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
│   ├── phase-6-dead-mans-switch-check-ins.md
│   └── phase-7-emergency-access-inheritance.md
├── .gitignore
├── package.json
└── README.md
```

## 3. Frontend Architecture (`frontend/`)

- **Session Authority (`src/context/AuthContext.jsx`):** Queries `GET /api/auth/me` and initializes CSRF tokens (`GET /api/auth/csrf-token`) on mount. Never stores passwords, OTPs, reset tokens, unlock tokens, VMKs, Shamir shares, private keys, or session IDs in `localStorage` or `sessionStorage`.
- **In-Memory App Lock Layer (`src/context/AppLockContext.jsx`, `AppLockGate.jsx`, `AppLockScreen.jsx`):** Starts locked on every fresh load, reload, or new tab whenever App Lock is enabled; stores `inMemoryUnlockToken` only inside JS memory (`services/api.js`); enforces 5-minute foreground/background inactivity using real wall-clock elapsed checks across `visibilitychange`/`focus` + DOM events; broadcasts cross-tab manual locks via zero-secret `BroadcastChannel("dep_app_lock")`.
- **Client-Side Zero-Plaintext Vault (`src/context/VaultContext.jsx`, `vaultKeyService.js`, `vaultCryptoService.js`, `vaultUnlockService.js`):** Generates a random 256-bit Owner Vault Master Key (`VMK`) in Web Crypto, wraps it with a non-extractable AES-256-GCM wrapping key derived from a separate Vault Passphrase using WASM `argon2id` (`hash-wasm`), generates a unique random 256-bit Per-Asset `DEK` (`keyFormatVersion: 2`) for every asset, wraps each `DEK` under `VMK` (`ownerWrappedDek`), wraps an independent random 256-bit `Emergency ReleaseKEK` under `VMK`, and encrypts every asset title, JSON category payload, filename, and document byte array before leaving the browser (while dual-reading any unmigrated `v1` assets cleanly and supporting crash-safe resumable `v1 -> v2` migration). Both `VMK` and transient keys live solely in JS RAM (`vaultUnlockService.js`) paired with `vmkReady` React state and are cleared + Object URLs revoked immediately upon Vault lock, App Lock activation, refresh, or logout.
- **Trusted Contacts, Recipient PKI & Shamir Splitting (`recipientKeyService.js`, `shamirShareService.js`, `TrustedContactsPage.jsx`, `RecoverySharingPage.jsx`):** Recipients generate ECDH P-256 keypairs in browser Web Crypto, solve server key-possession challenges locally, and Argon2id-wrap PKCS8 private keys prior to upload. For Phase 7 emergency inheritance, vault owners unwrap and split ONLY the owner-isolated `Emergency ReleaseKEK` (`shareTargetType: "emergency_release_kek"`, bound to `releaseKekVersion`) client-side using `shamir-secret-sharing` (`split`), encrypt each share per verified `recovery_participant` via ephemeral ECDH P-256 + HKDF-SHA256 + AES-256-GCM with AAD binding, and zero plaintext shares immediately. Legacy global-VMK (`vault_master_key`) share sets are explicitly rejected by all Phase 7 emergency recovery endpoints.
- **Credentialed Axios Client (`src/services/api.js`):** Configured with `withCredentials: true`, attaches `X-CSRF-Token` on mutations and `X-App-Unlock-Token` when unlocked, and separates `401 APP_LOCK_REQUIRED` (locks App Lock and purges Vault RAM state while preserving Phase 2 session) from `401 UNAUTHENTICATED`/`SESSION_INVALIDATED` (clears session auth and Vault RAM state).
- **Route Protection (`ProtectedRoute`, `AppLockGate`, `VaultAccessGate`, `PublicOnlyRoute`):** Prevents protected UI components from mounting or flashing before App Lock and Vault states are verified and unlocked, while keeping invitation responses (`/invitations/respond`), recipient key management (`/recovery-key`), and incoming trust views usable for authenticated non-vault-owner contacts.

## 4. Backend Architecture (`backend/`)

- **Factory Pattern (`app.js`):** Configures Helmet, credentialed CORS restricted to `FRONTEND_URL`, `cookie-parser`, Origin validation, MongoDB-backed `express-session` (`connect-mongo`), `csrf-csrf` double-submit CSRF protection, route rate limiters, and Phase 1–6 API routes (`/api/auth`, `/api/security`, `/api/app-lock`, `/api/vault`, `/api/assets`, `/api/trusted-contacts`, `/api/keys`, `/api/recovery`, `/api/dead-mans-switch`, `/api/emergency-reviews`).
- **Server-Blind Store (`vaultController.js`, `assetController.js`, `recipientKeyController.js`, `recoveryController.js`, `trustedContactController.js`):** Issues HMAC-signed pre-allocated IDs (`assetId`, `fileId`, `shareSetId`), verifies ECDH key-possession challenges without touching private keys, enforces strict single-use SHA-256 invitation tokens & email identity checks, isolates owner vs. contact vs. participant permissions strictly on the server, records immutable `TrustedContactAuditLog` rows without secrets, and invalidates dependent share sets whenever participants, roles, recipient keys, or thresholds change.
- **Dead-Man's Switch & Controlled Emergency Review (`deadMansSwitchScheduler.js`, `deadMansSwitchSchedulerService.js`, `deadMansSwitchService.js`, `deadMansSwitchNotificationService.js`):** Executes non-overlapping bounded UTC checks in the background (`DEAD_MANS_SWITCH_POLL_INTERVAL_MS`), sends deduplicated upcoming/missed/grace reminders via `NotificationDeliveryRecord`, escalates expired grace windows to `pending_emergency_review` alerts strictly for eligible emergency contacts without touching vaults, assets, or Shamir shares, and handles owner check-ins/cancellations cleanly.
- **Emergency Access Governance & Cryptographic ReleaseKEK Recovery (`emergencyAccessController.js`, `emergencyAccessService.js`, `emergencyAccessNotificationService.js`, `EmergencyAccess*` pages):** Separates Dead-Man's Switch liveness reviews from independent manual verification, enforces distinct non-requester quorum approvals + mandatory server-enforced waiting periods, empowers owner cancellation and reviewer dispute controls, stores strictly policy-permitted encrypted asset DEKs in `EmergencyAssetKeyGrant` wrapped under `Emergency ReleaseKEK` (never exposing owner `VMK` or `ownerWrappedDek`), coordinates zero-plaintext ECIES `emergency_release_kek` share contributions across recovery participants toward an authorized recipient, reconstructs ONLY `Emergency ReleaseKEK` strictly in recipient browser RAM via `shamir-secret-sharing` `combine()`, and unwraps solely granted permitted v2 asset DEKs so excluded assets remain cryptographically undecryptable.
- **Phase Specifications:** See [phase-2-authentication.md](phase-2-authentication.md), [phase-3-app-lock.md](phase-3-app-lock.md), [phase-4-digital-asset-vault.md](phase-4-digital-asset-vault.md), [phase-5-trusted-contacts-key-sharing.md](phase-5-trusted-contacts-key-sharing.md), [phase-6-dead-mans-switch-check-ins.md](phase-6-dead-mans-switch-check-ins.md), and [phase-7-emergency-access-inheritance.md](phase-7-emergency-access-inheritance.md).

## 5. Planned Enhancements

- **External Registry Adapters:** Future integration of optional external civil/legal verification webhooks beyond the manual non-requester verification attestation workflow.

# Database Schema — Digital Estate Planner

> **Implementation Status:**
> - **Implemented in Phase 2:** `User` (`users`), `TrustedDevice` (`trusteddevices`), `PendingDeviceVerification` (`pendingdeviceverifications`), and MongoDB-backed `sessions` (`connect-mongo`).
> - **Implemented in Phase 3:** `AppLockSettings` (`applocksettings`), `PasskeyCredential` (`passkeycredentials`), `WebAuthnChallenge` (`webauthnchallenges`), and `AppUnlockGrant` (`appunlockgrants`).
> - **Planned for Phases 4–5:** `DigitalAssets`, `TrustedContacts`, `CheckIns`, `EmergencyCases`, `KeyShares`, and `AuditLogs`.

## Implemented Collections (Phase 2)

### 1. `users` (`backend/models/User.js`)
- `_id`: ObjectId
- `name`: String (trimmed, 2–100 chars)
- `email`: String (unique lowercase index, max 254 chars)
- `passwordHash`: String (Argon2id PHC string, `select: false`)
- `emailVerified`: Boolean (default `false`)
- `emailVerificationTokenHash`: String | null (SHA-256 hex digest, sparse index, `select: false`)
- `emailVerificationExpiresAt`: Date | null (`select: false`)
- `passwordResetTokenHash`: String | null (SHA-256 hex digest, sparse index, `select: false`)
- `passwordResetExpiresAt`: Date | null (`select: false`)
- `passwordChangedAt`: Date | null
- `accountStatus`: Enum (`"active"`, `"disabled"`, default `"active"`)
- `createdAt`, `updatedAt`: Date

### 2. `sessions` (`connect-mongo` with `stringify: false`)
- `_id`: String (Express session ID; never exposed via API responses)
- `expires`: Date (MongoDB TTL index)
- `session`: Object
  - `cookie`: Express session cookie metadata
  - `userId`: String (indexed `session.userId`)
  - `sessionPublicId`: String (UUID v4 exposed to frontend for revocation)
  - `trustedDeviceId`: String | null (binds session to originating TrustedDevice for remote revocation)
  - `authenticatedAt`: Number (epoch ms; validated against `passwordChangedAt`)
  - `reauthenticatedAt`: Number | undefined (epoch ms from `POST /api/auth/reauthenticate` step-up check)
  - `createdAt`: Number (epoch ms)
  - `lastActivityAt`: Number (epoch ms)
  - `deviceName`, `userAgent`, `ipAddress`: String

### 3. `trusteddevices` (`backend/models/TrustedDevice.js`)
- `_id`: ObjectId
- `userId`: ObjectId (ref `User`, indexed)
- `deviceTokenHash`: String (unique SHA-256 digest of 32-byte cookie token, `select: false`)
- `deviceName`: String
- `userAgent`: String (bounded summary for audit display)
- `ipAddress`: String
- `lastUsedAt`: Date
- `expiresAt`: Date (TTL index `expireAfterSeconds: 0` + explicit app-level comparison)
- `revokedAt`: Date | null
- `createdAt`, `updatedAt`: Date

### 4. `pendingdeviceverifications` (`backend/models/PendingDeviceVerification.js`)
- `_id`: ObjectId
- `userId`: ObjectId (ref `User`, indexed)
- `challengeTokenHash`: String (unique SHA-256 digest of HttpOnly challenge cookie)
- `otpHash`: String (Argon2id hash of 6-digit numeric OTP)
- `attempts`: Number (default `0`)
- `maxAttempts`: Number (default `5`)
- `resendCount`: Number (default `0`)
- `lastSentAt`: Date
- `userAgent`, `ipAddress`: String
- `expiresAt`: Date (5-minute TTL index `expireAfterSeconds: 0` + explicit app-level comparison)
- `consumedAt`: Date | null (atomically set on OTP verification to prevent reuse)
- `createdAt`, `updatedAt`: Date

---

## Implemented Collections (Phase 3)

### 5. `applocksettings` (`backend/models/AppLockSettings.js`)
- `_id`: ObjectId
- `userId`: ObjectId (ref `User`, unique index)
- `enabled`: Boolean (default `false`)
- `lockOnReopen`: Boolean (default `true`; reopening/refresh always locks via volatile RAM token)
- `lockOnInactivity`: Boolean (default `true`)
- `inactivityTimeoutSeconds`: Number (default `300` [5 min], bounded `60..1800`)
- `primaryMethod`: Enum (`"webauthn"`, `"pin"`, default `"webauthn"`)
- `fallbackMethod`: Enum (`"pin"`, default `"pin"`)
- `freshPageLoadLocked`, `browserRefreshLocked`, `manualLockSupported`: Boolean (all default `true`)
- `webauthnUserId`: String (32-byte CSPRNG unpadded Base64URL handle)
- `pinHash`: String | null (Argon2id PHC string, `select: false`; never returned)
- `pinFailedAttempts`: Number (default `0`)
- `pinLockedUntil`: Date | null (progressive cooldown after repeated wrong PIN attempts)
- `pinUpdatedAt`, `lastConfiguredAt`: Date | null
- `createdAt`, `updatedAt`: Date

### 6. `passkeycredentials` (`backend/models/PasskeyCredential.js`)
- `_id`: ObjectId
- `userId`: ObjectId (ref `User`, indexed with `revokedAt`)
- `credentialId`: String (unique Base64URL credential identifier)
- `publicKey`: Buffer (COSE public key bytes, `select: false`; zero biometric templates stored)
- `counter`: Number (default `0`; monotonic verification when counter > 0, supports zero-counter authenticators)
- `transports`: [String]
- `credentialDeviceType`: Enum (`"singleDevice"`, `"multiDevice"`)
- `credentialBackedUp`: Boolean
- `aaguid`: String
- `friendlyName`: String (1–80 chars)
- `attachmentType`: Enum (`"platform"`, `"cross-platform"`, `"unknown"`)
- `lastUsedAt`: Date | null
- `revokedAt`: Date | null
- `createdAt`, `updatedAt`: Date

### 7. `webauthnchallenges` (`backend/models/WebAuthnChallenge.js`)
- `_id`: ObjectId
- `userId`: ObjectId (ref `User`, indexed)
- `sessionBindingHash`: String (SHA-256 hex digest of `req.sessionID`)
- `challenge`: String (CSPRNG Base64URL WebAuthn challenge)
- `type`: Enum (`"registration"`, `"authentication"`)
- `expectedUserVerification`: Enum (`"required"`, `"preferred"`, `"discouraged"`)
- `expiresAt`: Date (5-minute TTL index + explicit comparison)
- `consumedAt`: Date | null (atomically set via `findOneAndUpdate` to prevent replay)
- `createdAt`, `updatedAt`: Date

### 8. `appunlockgrants` (`backend/models/AppUnlockGrant.js`)
- `_id`: ObjectId
- `userId`: ObjectId (ref `User`, indexed)
- `sessionBindingHash`: String (SHA-256 hex digest of `req.sessionID`, indexed)
- `tokenHash`: String (unique SHA-256 hex digest of 32-byte CSPRNG unlock token, `select: false`)
- `unlockMethod`: Enum (`"webauthn"`, `"pin"`, `"setup"`)
- `inactivityTimeoutMs`: Number (default `300000`)
- `lastActivityAt`: Date (updated on valid activity/requests)
- `expiresAt`: Date (TTL index `expireAfterSeconds: 0` + explicit comparison)
- `revokedAt`: Date | null (set on manual Lock Now, timeout, logout, session/device revocation, password reset)
- `createdAt`, `updatedAt`: Date

---

## Planned Collections (Phases 4–5 — Not Yet Implemented)

| Collection | Primary Purpose | Target Phase |
| :--- | :--- | :--- |
| `DigitalAssets` | AES-256-GCM encrypted vault entries (accounts, subscriptions, recovery keys) | Phase 4 |
| `TrustedContacts` | Designated emergency contacts, roles, verification status | Phase 4 |
| `KeyShares` | Shamir's Secret Sharing fragments bound to recovery policies | Phase 4 |
| `CheckIns` | Owner liveness check-in history, due dates, grace periods | Phase 5 |
| `EmergencyCases` | Triggered incapacity/death/lost-device workflows and quorum approvals | Phase 5 |
| `AuditLogs` | Append-only security & access event log | Phase 4+ |

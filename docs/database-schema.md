# Database Schema — Digital Estate Planner

> **Implementation Status:**
> - **Implemented in Phase 2:** `User` (`users`), `TrustedDevice` (`trusteddevices`), `PendingDeviceVerification` (`pendingdeviceverifications`), and MongoDB-backed `sessions` (`connect-mongo`).
> - **Implemented in Phase 3:** `AppLockSettings` (`applocksettings`), `PasskeyCredential` (`passkeycredentials`), `WebAuthnChallenge` (`webauthnchallenges`), and `AppUnlockGrant` (`appunlockgrants`).
> - **Implemented in Phase 4:** `Vault` (`vaults`), `DigitalAsset` (`digitalassets`), and `VaultFile` (`vaultfiles`).
> - **Planned for Future Phases:** `TrustedContacts`, `KeyShares`, `CheckIns`, `EmergencyCases`, and `AuditLogs`.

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

## Implemented Collections (Phase 4)

### 9. `vaults` (`backend/models/Vault.js`)
- `_id`: ObjectId
- `userId`: ObjectId (ref `User`, unique index — one vault per account)
- `wrappedMasterKey`: String (Base64 AES-256-GCM wrapped 256-bit VMK + 16-byte tag; never plaintext VMK)
- `wrappingSalt`: String (Base64 16–64 byte unique CSPRNG Argon2id salt)
- `wrappingIV`: String (Base64 12-byte 96-bit CSPRNG AES-GCM IV)
- `kdfAlgorithm`: Enum (`"argon2id"`)
- `kdfParameters`: `{ memoryCost, timeCost, parallelism, hashLength }` (bounded server-side: `memoryCost` 16384–262144 KiB, `timeCost` 2–16, `parallelism` 1–8, `hashLength` 32)
- `encryptionAlgorithm`: Enum (`"AES-256-GCM"`)
- `encryptionVersion`: Number (default `1`)
- `keyVersion`: Number (starts at `1`, monotonically incremented on passphrase rotation)
- `createdAt`, `updatedAt`: Date

### 10. `digitalassets` (`backend/models/DigitalAsset.js`)
- `_id`: ObjectId (pre-allocated by server for client AAD binding)
- `userId`: ObjectId (ref `User`, compound indexes `{ userId: 1, updatedAt: -1 }` and `{ userId: 1, category: 1, updatedAt: -1 }`)
- `category`: Enum (12 fixed categories: `Personal Documents`, `Financial Information`, `Insurance`, `Bank and Financial Accounts`, `Online Accounts`, `Subscriptions`, `Cloud Storage`, `Social Media`, `Domain and Hosting`, `Recovery Instructions`, `Digital Memories`, `Other`)
- `encryptedTitle`: String (Base64 AES-256-GCM ciphertext)
- `titleIV`: String (Base64 12-byte IV, distinct from `encryptionIV`)
- `encryptedPayload`: String (Base64 AES-256-GCM ciphertext of category JSON fields & notes)
- `encryptionIV`: String (Base64 12-byte IV)
- `encryptionVersion`: Number (default `1`)
- `assetVersion`: Number (starts at `1`, incremented atomically on updates and bound into AAD)
- `fileReferences`: [ObjectId] (ref `VaultFile`)
- `createdAt`, `updatedAt`: Date

### 11. `vaultfiles` (`backend/models/VaultFile.js`)
- `_id`: ObjectId (pre-allocated by server for client AAD binding)
- `userId`: ObjectId (ref `User`, compound index `{ userId: 1, assetId: 1, createdAt: -1 }`)
- `assetId`: ObjectId (ref `DigitalAsset`, indexed)
- `encryptedFileLocation`: String (`select: false`, relative randomized `<userId>/<32hex>.enc` object key)
- `encryptedFileName`: String (Base64 AES-256-GCM ciphertext; plaintext filename never stored)
- `fileNameIV`: String (Base64 12-byte IV, distinct from `encryptionIV`)
- `encryptionIV`: String (Base64 12-byte IV for file bytes)
- `encryptionVersion`: Number (default `1`)
- `mimeType`: String (allowlisted safe document MIME type validated locally via magic bytes + server check)
- `encryptedSize`: Number (ciphertext bytes, min `17`)
- `createdAt`, `updatedAt`: Date

---

## Planned Collections (Future Phases — Not Yet Implemented)

| Collection | Primary Purpose | Target Phase |
| :--- | :--- | :--- |
| `TrustedContacts` | Designated emergency contacts, roles, verification status | Phase 5+ |
| `KeyShares` | Shamir's Secret Sharing fragments bound to recovery policies | Phase 5+ |
| `CheckIns` | Owner liveness check-in history, due dates, grace periods | Future Phase |
| `EmergencyCases` | Triggered incapacity/death/lost-device workflows and quorum approvals | Future Phase |
| `AuditLogs` | Append-only security & access event log | Future Phase |

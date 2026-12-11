# Database Schema — Digital Estate Planner

> **Implementation Status:**
> - **Implemented in Phase 2:** `User` (`users`), `TrustedDevice` (`trusteddevices`), `PendingDeviceVerification` (`pendingdeviceverifications`), and MongoDB-backed `sessions` (`connect-mongo`).
> - **Planned for Phases 3–5:** `DigitalAssets`, `TrustedContacts`, `Passkeys`, `AppLockSettings`, `CheckIns`, `EmergencyCases`, `KeyShares`, and `AuditLogs`.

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
  - `authenticatedAt`: Number (epoch ms; validated against `passwordChangedAt`)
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

## Planned Collections (Phases 3–5 — Not Yet Implemented)

| Collection | Primary Purpose | Target Phase |
| :--- | :--- | :--- |
| `DigitalAssets` | AES-256-GCM encrypted vault entries (accounts, subscriptions, recovery keys) | Phase 3 |
| `Passkeys` | WebAuthn public-key credentials, credential IDs, sign counters | Phase 3 |
| `AppLockSettings` | Per-user 6-digit PIN verifier (Argon2id), auto-lock timeout, lockout state | Phase 3 |
| `TrustedContacts` | Designated emergency contacts, roles, verification status | Phase 4 |
| `KeyShares` | Shamir's Secret Sharing fragments bound to recovery policies | Phase 4 |
| `CheckIns` | Owner liveness check-in history, due dates, grace periods | Phase 5 |
| `EmergencyCases` | Triggered incapacity/death/lost-device workflows and quorum approvals | Phase 5 |
| `AuditLogs` | Append-only security & access event log | Phase 3+ |

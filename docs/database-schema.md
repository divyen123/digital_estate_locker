# Planned Database Schema — Digital Estate Planner

> **Phase 1 Status:** **None of the domain models below are implemented in Phase 1.**  
> In Phase 1, `backend/models/` is intentionally empty. Only MongoDB connectivity (`backend/config/db.js`) is active. This document serves as the architectural blueprint for Phase 2 and beyond.

## Planned Collections Overview

| Collection | Primary Purpose | Phase |
| :--- | :--- | :--- |
| `Users` | Core account identity, Argon2id password verifier, recovery & switch preferences | Phase 2 |
| `Sessions` | Server-side session records, device metadata, expiration, revocation state | Phase 2 |
| `DigitalAssets` | Encrypted vault entries (accounts, subscriptions, recovery keys, instructions) | Phase 3 |
| `TrustedContacts` | Designated emergency contacts, roles, verification status, invitation tokens | Phase 4 |
| `Passkeys` | WebAuthn public-key credentials, credential IDs, sign counters, transports | Phase 2 |
| `AppLockSettings` | Per-user 6-digit PIN verifier (Argon2id), auto-lock timeout, lockout counters | Phase 2 |
| `CheckIns` | User liveness check-in history, scheduled next deadline, grace-period timestamps | Phase 5 |
| `EmergencyCases` | Triggered incapacity/death/lost-device workflows, approvals, release timeline | Phase 5 |
| `KeyShares` | Shamir's Secret Sharing fragments bound to trusted contacts / vault recovery policy | Phase 4 |
| `AuditLogs` | Immutable security & access event trail (tamper-evident metadata) | Phase 2+ |

---

## Collection Specifications (Planned)

### 1. `Users`
Stores account identity and high-level security posture. Never stores plaintext passwords or plaintext master encryption keys.
- `_id`: ObjectId
- `email`: String (unique, normalized lowercase, indexed)
- `fullName`: String
- `passwordHash`: String (Argon2id PHC string)
- `kdfSalt`: String (per-user salt for key derivation)
- `accountStatus`: Enum (`"active"`, `"locked"`, `"emergency_pending"`, `"released"`)
- `deadMansSwitchEnabled`: Boolean
- `checkInIntervalDays`: Number
- `gracePeriodDays`: Number
- `createdAt`, `updatedAt`: Date

### 2. `Sessions`
Server-side session state (backed by HTTP-only, `SameSite`, `Secure` session cookies).
- `_id`: ObjectId
- `userId`: ObjectId (ref `Users`, indexed)
- `sessionTokenHash`: String (SHA-256 hash of opaque token, unique)
- `userAgent`, `ipHash`: String
- `deviceLabel`: String
- `isElevated`: Boolean (step-up auth flag for sensitive vault/release operations)
- `expiresAt`: Date (TTL index)
- `revokedAt`: Date | null
- `createdAt`: Date

### 3. `DigitalAssets`
Stores digital account records, subscriptions, recovery hints, and estate directives. Sensitive payloads are encrypted with AES-256-GCM before persistence.
- `_id`: ObjectId
- `ownerId`: ObjectId (ref `Users`, indexed)
- `category`: Enum (`"financial"`, `"cloud_storage"`, `"email_identity"`, `"subscription"`, `"crypto_hardware"`, `"device_recovery"`, `"legal_instruction"`)
- `title`: String (or encrypted envelope depending on privacy tier)
- `providerName`: String
- `importanceLevel`: Enum (`"critical"`, `"high"`, `"standard"`)
- `releasePolicy`: Enum (`"emergency_only"`, `"lost_device_recovery"`, `"posthumous_only"`)
- `encryptedPayload`: Object (`ciphertext`, `iv`, `authTag`, `keyVersion`, `aad`)
- `assignedContactIds`: [ObjectId] (ref `TrustedContacts`)
- `createdAt`, `updatedAt`: Date

### 4. `TrustedContacts`
Individuals designated to receive emergency notifications, verify liveness/emergencies, or hold Shamir shares.
- `_id`: ObjectId
- `ownerId`: ObjectId (ref `Users`, indexed)
- `contactUserId`: ObjectId | null (optional linked `Users` account)
- `name`: String
- `email`: String
- `relationship`: String
- `role`: Enum (`"verifier"`, `"executor"`, `"beneficiary"`, `"recovery_custodian"`)
- `verificationStatus`: Enum (`"pending_invite"`, `"verified"`, `"revoked"`)
- `inviteTokenHash`: String | null
- `canInitiateLostDevice`: Boolean
- `createdAt`, `updatedAt`: Date

### 5. `Passkeys`
WebAuthn / FIDO2 credentials registered by the user for phishing-resistant authentication and step-up verification.
- `_id`: ObjectId
- `userId`: ObjectId (ref `Users`, indexed)
- `credentialId`: String (base64url, unique)
- `publicKey`: Buffer / Base64url
- `counter`: Number
- `transports`: [String]
- `deviceType`: String (`"singleDevice"` | `"multiDevice"`)
- `backedUp`: Boolean
- `friendlyName`: String
- `lastUsedAt`, `createdAt`: Date

### 6. `AppLockSettings`
Quick re-authentication / screen-lock layer protecting active sessions on shared or mobile devices.
- `_id`: ObjectId
- `userId`: ObjectId (ref `Users`, unique)
- `enabled`: Boolean
- `pinHash`: String (Argon2id hash of 6-digit PIN; rate-limited & wiped on excessive failures)
- `autoLockSeconds`: Number
- `failedAttempts`: Number
- `lockedUntil`: Date | null
- `updatedAt`: Date

### 7. `CheckIns`
Tracks owner liveness proofs for the Dead-Man's Switch.
- `_id`: ObjectId
- `userId`: ObjectId (ref `Users`, indexed)
- `checkedInAt`: Date
- `method`: Enum (`"web_session"`, `"passkey"`, `"email_magic_link"`, `"app_unlock"`)
- `nextDueAt`: Date (indexed for background scheduler queries)
- `graceExpiresAt`: Date
- `status`: Enum (`"healthy"`, `"warning_sent"`, `"grace_active"`, `"triggered"`)

### 8. `EmergencyCases`
Represents an active recovery or estate-release event (lost device, incapacitation, or unresponsiveness).
- `_id`: ObjectId
- `ownerId`: ObjectId (ref `Users`, indexed)
- `caseType`: Enum (`"dead_mans_switch"`, `"lost_device"`, `"emergency_request"`)
- `status`: Enum (`"cooling_off"`, `"awaiting_quorum"`, `"approved"`, `"vetoed_by_owner"`, `"released"`, `"closed"`)
- `requiredApprovals`: Number
- `approvals`: [{ `contactId`: ObjectId, `decision`: Enum, `decidedAt`: Date, `verificationMethod`: String }]
- `coolingOffEndsAt`: Date
- `ownerNotifiedAt`: Date
- `releasedAt`: Date | null
- `createdAt`, `updatedAt`: Date

### 9. `KeyShares`
Stores encrypted Shamir's Secret Sharing (`t-of-n`) fragments for splitting the vault recovery secret without storing a single reconstructible master copy in one place.
- `_id`: ObjectId
- `ownerId`: ObjectId (ref `Users`, indexed)
- `policyId`: String (identifies sharing generation / rotation epoch)
- `threshold`: Number (`t`)
- `totalShares`: Number (`n`)
- `shareIndex`: Number
- `holderType`: Enum (`"trusted_contact"`, `"platform_escrow"`, `"owner_offline_kit"`)
- `trustedContactId`: ObjectId | null (ref `TrustedContacts`)
- `encryptedShare`: Object (`ciphertext`, `iv`, `authTag`)
- `status`: Enum (`"active"`, `"submitted_for_case"`, `"rotated"`, `"revoked"`)
- `createdAt`: Date

### 10. `AuditLogs`
Append-only security event log for accountability and anomaly detection.
- `_id`: ObjectId
- `ownerId`: ObjectId (ref `Users`, indexed)
- `actorType`: Enum (`"owner"`, `"trusted_contact"`, `"system_job"`)
- `actorId`: ObjectId | null
- `action`: String (e.g., `"AUTH_LOGIN"`, `"PASSKEY_ADDED"`, `"ASSET_VIEWED"`, `"CHECKIN_MISSED"`, `"SHARE_SUBMITTED"`)
- `resourceType`: String
- `resourceId`: ObjectId | null
- `metadata`: Object (non-secret context only; never logs plaintext secrets, PINs, or tokens)
- `timestamp`: Date (indexed)

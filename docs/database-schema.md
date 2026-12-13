# Database Schema — Digital Estate Planner

> **Implementation Status:**
> - **Implemented in Phase 2:** `User` (`users`), `TrustedDevice` (`trusteddevices`), `PendingDeviceVerification` (`pendingdeviceverifications`), and MongoDB-backed `sessions` (`connect-mongo`).
> - **Implemented in Phase 3:** `AppLockSettings` (`applocksettings`), `PasskeyCredential` (`passkeycredentials`), `WebAuthnChallenge` (`webauthnchallenges`), and `AppUnlockGrant` (`appunlockgrants`).
> - **Implemented in Phase 4:** `Vault` (`vaults`), `DigitalAsset` (`digitalassets`), and `VaultFile` (`vaultfiles`).
> - **Implemented in Phase 5:** `ContactInvitation` (`contactinvitations`), `TrustedContact` (`trustedcontacts`), `RecipientPublicKey` (`recipientpublickeys`), `RecipientKeyChallenge` (`recipientkeychallenges`), `RecoveryConfiguration` (`recoveryconfigurations`), `KeyShareSet` (`keysharesets`), `EncryptedKeyShare` (`encryptedkeyshares`), and `TrustedContactAuditLog` (`trustedcontactauditlogs`).
> - **Implemented in Phase 6:** `DeadMansSwitchConfiguration` (`deadmansswitchconfigurations`), `CheckInEvent` (`checkinevents`), `MissedCheckInEvent` (`missedcheckinevents`), `EmergencyReview` (`emergencyreviews`), `EmergencyReviewResponse` (`emergencyreviewresponses`), and `NotificationDeliveryRecord` (`notificationdeliveryrecords`).
> - **Implemented in Phase 7:** `EmergencyAccessPolicy` (`emergencyaccesspolicies`), `EmergencyAccessRequest` (`emergencyaccessrequests`), `EmergencyAccessDecision` (`emergencyaccessdecisions`), and `EmergencyShareContribution` (`emergencysharecontributions`).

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
- `encryptionSchemaVersion`: Number (`1` or `2` when Per-Asset DEK & Emergency ReleaseKEK hierarchy is initialized)
- `wrappedEmergencyReleaseKek`: String | null (Base64 AES-256-GCM wrapped 256-bit `ReleaseKEK` wrapped under owner `VMK` with `DEP-RELEASE-KEK-v1` AAD; never plaintext)
- `releaseKekIv`: String | null (Base64 12-byte 96-bit CSPRNG IV)
- `releaseKekVersion`: Number (starts `0`; increments cleanly on every `ReleaseKEK` rotation)
- `releaseKekVaultKeyVersion`: Number | null (owner `Vault.keyVersion` under which `ReleaseKEK` was wrapped)
- `releaseKekRotationRequired`: Boolean (`true` when asset exclusions or policy narrowing occur while `ReleaseKEK` exists, blocking new share sets or old grants until rotated)
- `createdAt`, `updatedAt`: Date

### 10. `digitalassets` (`backend/models/DigitalAsset.js`)
- `_id`: ObjectId (pre-allocated by server for client AAD binding)
- `userId`: ObjectId (ref `User`, compound indexes `{ userId: 1, updatedAt: -1 }` and `{ userId: 1, category: 1, updatedAt: -1 }`)
- `category`: Enum (12 fixed categories: `Personal Documents`, `Financial Information`, `Insurance`, `Bank and Financial Accounts`, `Online Accounts`, `Subscriptions`, `Cloud Storage`, `Social Media`, `Domain and Hosting`, `Recovery Instructions`, `Digital Memories`, `Other`)
- `encryptedTitle`: String (Base64 AES-256-GCM ciphertext)
- `titleIV`: String (Base64 12-byte IV, distinct from `encryptionIV`)
- `encryptedPayload`: String (Base64 AES-256-GCM ciphertext of category JSON fields & notes)
- `encryptionIV`: String (Base64 12-byte IV)
- `encryptionVersion`: Number (`1` for legacy VMK records, `2` for per-asset DEK records)
- `keyFormatVersion`: Number (`1` legacy VMK or `2` per-asset DEK; omitted/legacy assets remain owner-readable without breaking backward compatibility)
- `ownerWrappedDek`: String | null (Base64 AES-256-GCM wrapped random 256-bit asset DEK wrapped under owner `VMK` with `DEP-OWNER-DEK-v1` AAD)
- `ownerDekIv`: String | null (Base64 12-byte IV)
- `ownerDekVaultKeyVersion`: Number (owner `Vault.keyVersion` that wrapped `ownerWrappedDek`)
- `dekVersion`: Number (starts at `1`, bound into `DEP-OWNER-DEK-v1` & `DEP-EMERGENCY-GRANT-v1` AAD)
- `migrationState`: Enum (`"none"`, `"in_progress"`, `"committed_unverified"`, `"migrated"`) for resumable crash-safe `v1 -> v2` migration
- `migrationVerifiedAt`: Date | null
- `pendingMigrationFiles`: Array (`select: false`) staging re-encrypted `v2` file metadata/locations during `v1 -> v2` migration prior to atomic commit & confirmation
- `pendingMigrationBackup`: Mixed (`select: false`) preserving the complete pre-migration `v1` ciphertext, IVs, and `VaultFile` metadata across commit until client verification confirms (`POST .../confirm`), enabling lossless restoration via `POST .../rollback` if verification fails
- `assetVersion`: Number (starts at `1`, incremented atomically on updates and bound into AAD)
- `fileReferences`: [ObjectId] (ref `VaultFile`)
- `createdAt`, `updatedAt`: Date

### 11. `vaultfiles` (`backend/models/VaultFile.js`)
- `_id`: ObjectId (pre-allocated by server for client AAD binding)
- `userId`: ObjectId (ref `User`, compound index `{ userId: 1, assetId: 1, createdAt: -1 }`)
- `assetId`: ObjectId (ref `DigitalAsset`, indexed)
- `encryptedFileLocation`: String (`select: false`, relative randomized `<userId>/<32hex>.enc` object key)
- `legacyFileLocation`: String | null (`select: false`, preserved until client-side `v1 -> v2` verification confirm completes, then safely purged)
- `encryptedFileName`: String (Base64 AES-256-GCM ciphertext; plaintext filename never stored)
- `fileNameIV`: String (Base64 12-byte IV, distinct from `encryptionIV`)
- `encryptionIV`: String (Base64 12-byte IV for file bytes)
- `encryptionVersion`: Number (`1` or `2`)
- `keyFormatVersion`: Number (`1` legacy VMK or `2` encrypted under parent asset DEK)
- `dekVersion`: Number (default `1`)
- `mimeType`: String (allowlisted safe document MIME type validated locally via magic bytes + server check)
- `encryptedSize`: Number (ciphertext bytes, min `17`)
- `createdAt`, `updatedAt`: Date

---

## Implemented Collections (Phase 5)

### 12. `contactinvitations` (`backend/models/ContactInvitation.js`)
- `_id`: ObjectId
- `ownerUserId`: ObjectId (ref `User`, indexed)
- `invitedEmail`: String (lowercase, trimmed, max 254 chars)
- `contactName`: String (2–100 chars)
- `relationship`: String (optional, max 80)
- `personalNote`: String (optional, max 500)
- `assignedRole`: Enum (`"trusted_contact"`, `"recovery_participant"`, `"emergency_contact"`)
- `status`: Enum (`"pending"`, `"accepted"`, `"declined"`, `"expired"`, `"revoked"`)
- `tokenHash`: String (SHA-256 hex digest, `select: false`; partial unique index `uniq_pending_invitation_token_hash` where `tokenHash: { $type: "string" }`)
- `expiresAt`: Date (single-use TTL + explicit app-level check)
- `resendCount`, `lastSentAt`, `acceptedByUserId`, `respondedAt`, `revokedAt`
- Indexes: `{ ownerUserId: 1, invitedEmail: 1 }` partial unique where `{ status: "pending" }`; `{ ownerUserId: 1, createdAt: -1 }`; `{ invitedEmail: 1, status: 1 }`.

### 13. `trustedcontacts` (`backend/models/TrustedContact.js`)
- `_id`: ObjectId
- `ownerUserId`: ObjectId (ref `User`)
- `contactUserId`: ObjectId (ref `User`)
- `invitationId`: ObjectId (ref `ContactInvitation`)
- `displayName`, `contactEmail`, `relationship`, `personalNote`
- `role`: Enum (`"trusted_contact"`, `"recovery_participant"`, `"emergency_contact"`)
- `receiveEmergencyNotifications`: Boolean | null (defaults `true` when accepted as `"emergency_contact"`, `false` otherwise; explicitly owner-controlled)
- `status`: Enum (`"active"`, `"removed"`)
- `verifiedAt`, `roleUpdatedAt`, `removedAt`
- Indexes: `{ ownerUserId: 1, contactUserId: 1 }` unique partial where `{ status: "active" }`; `{ ownerUserId: 1, status: 1, role: 1 }`; `{ contactUserId: 1, status: 1 }`.

### 14. `recipientpublickeys` (`backend/models/RecipientPublicKey.js`)
- `_id`: ObjectId
- `userId`: ObjectId (ref `User`)
- `keyAlgorithm`: Enum (`"ECDH-P256"`)
- `publicKeySpkiB64`: String (Base64 SPKI ASN.1 key)
- `keyFingerprint`: String (64-hex SHA-256 digest)
- `wrappedPrivateKey`: String (Argon2id + AES-256-GCM wrapped PKCS8 envelope encrypted strictly by recipient browser; never plaintext)
- `wrappingSalt`, `wrappingIV`, `kdfAlgorithm`, `kdfParameters`
- `keyVersion`: Number (monotonic >= 1)
- `possessionVerifiedAt`: Date
- `status`: Enum (`"active"`, `"superseded"`, `"revoked"`)
- Indexes: `uniq_active_recipient_key_per_user` partial unique on `{ userId: 1 }` where `{ status: "active" }`; `{ userId: 1, keyVersion: -1 }`.

### 15. `recipientkeychallenges` (`backend/models/RecipientKeyChallenge.js`)
- `_id`: ObjectId
- `userId`: ObjectId (ref `User`)
- `publicKeySpkiB64`, `keyFingerprint`
- `challengeSecretHash`: String (SHA-256 hash of server ephemeral ECDH possession nonce, `select: false`)
- `expiresAt`: Date (5-min TTL index + explicit comparison)
- `consumedAt`: Date | null (atomically consumed single-use)

### 16. `recoveryconfigurations` (`backend/models/RecoveryConfiguration.js`)
- `_id`: ObjectId
- `ownerUserId`: ObjectId (unique index), `vaultId`: ObjectId (unique index)
- `requiredThreshold`: Number (default `3`, min `2`, max `12`)
- `totalParticipants`: Number (default `5`, min `2`, max `12`)
- `participantContactIds`: `[ObjectId]` (ref `TrustedContact`)
- `activeShareSetId`: ObjectId | null (ref legacy `KeyShareSet` for `vault_master_key`)
- `activeEmergencyShareSetId`: ObjectId | null (ref `KeyShareSet` for `emergency_release_kek`)
- `needsRegeneration`: Boolean
- `emergencyNeedsRegeneration`: Boolean
- `lastConfiguredAt`: Date

### 17. `keysharesets` (`backend/models/KeyShareSet.js`)
- `_id`: ObjectId (pre-allocated `shareSetId` for client share AAD binding)
- `ownerUserId`, `vaultId`
- `shareTargetType`: Enum (`"vault_master_key"` legacy owner disaster recovery, `"emergency_release_kek"` Phase 7 selective emergency inheritance)
- `releaseKekVersion`: Number | null (required `>= 1` when `shareTargetType === "emergency_release_kek"`)
- `vaultKeyVersion`, `threshold`, `totalShares`
- `participantRefs`: `[{ trustedContactId, contactUserId, shareIndex, recipientKeyVersion, recipientKeyFingerprint }]`
- `status`: Enum (`"active"`, `"superseded"`, `"revoked"`)
- `revocationReason`, `revokedAt`
- Indexes: `uniq_active_share_set_per_owner_target` partial unique on `{ ownerUserId: 1, shareTargetType: 1 }` where `{ status: "active" }`; `{ ownerUserId: 1, createdAt: -1 }`.

### 18. `encryptedkeyshares` (`backend/models/EncryptedKeyShare.js`)
- `_id`: ObjectId
- `ownerUserId`, `vaultId`, `shareSetId`, `trustedContactId`, `recipientUserId`, `recipientPublicKeyId`
- `shareTargetType`: Enum (`"vault_master_key"`, `"emergency_release_kek"`), `releaseKekVersion`: Number | null
- `recipientKeyVersion`, `recipientKeyFingerprint`, `vaultKeyVersion`, `shareIndex`
- `ephemeralPublicKeySpkiB64`: String (sender ephemeral ECDH P-256 SPKI)
- `encryptedShareCiphertext`: String (Base64 AES-256-GCM ciphertext of Shamir share bytes; zero plaintext)
- `encryptionIV`: String (Base64 12-byte unique IV)
- `encryptionAlgorithm`: Enum (`"ECDH-P256+HKDF-SHA256+AES-256-GCM"`)
- `encryptionVersion`: Number (`1` or `2` for `emergency_release_kek`)
- `status`: Enum (`"active"`, `"superseded"`, `"revoked"`)
- Indexes: unique `{ shareSetId: 1, recipientUserId: 1 }`; unique `{ shareSetId: 1, shareIndex: 1 }`; `{ recipientUserId: 1, status: 1 }`.

### 19. `trustedcontactauditlogs` (`backend/models/TrustedContactAuditLog.js`)
- `_id`: ObjectId
- `ownerUserId`, `actorUserId`, `actorRole` (`"owner"`, `"contact"`, `"recipient_user"`, `"system"`)
- `eventType` (27 audited Phase 5 & Phase 6 lifecycle events)
- `targetContactId`, `targetInvitationId`, `targetShareSetId`, `targetMissedCheckInId`, `targetReviewId`
- `outcome` (`"success"`, `"rejected"`), `details` (bounded safe string, zero secrets), `createdAt`

---

## Implemented Collections (Phase 6)

### 20. `deadmansswitchconfigurations` (`backend/models/DeadMansSwitchConfiguration.js`)
- `_id`: ObjectId
- `ownerUserId`: ObjectId (unique index, ref `User`)
- `enabled`: Boolean (`false` initially)
- `status`: Enum (`"disabled"`, `"active"`, `"grace_period"`, `"pending_emergency_review"`)
- `checkInIntervalDays`: Number (`7`, `14`, `30` default, `60`, `90`)
- `gracePeriodDays`: Number (`7`, `14` default, `30`)
- `reminderDaysBefore`: `[Number]` (unique subset of `[7, 3, 1, 0]`, default `[3, 1, 0]`)
- `notificationPreferences`: `{ email: Boolean, graceReminderCadenceDays: 0 | 1 | 3 | 7 }`
- `emergencyInstructions`: String (max 1000 chars, non-sensitive review notes only)
- `lastCheckInAt`, `nextCheckInDueAt`, `missedCheckInAt`, `gracePeriodEndsAt` (UTC `Date`)
- `activeMissedEventId`, `activeReviewId`, `enabledAt`, `disabledAt`, `lastEvaluatedAt`, `processingLockUntil`
- Indexes: unique `{ ownerUserId: 1 }`; `{ enabled: 1, status: 1, nextCheckInDueAt: 1 }`; `{ enabled: 1, status: 1, gracePeriodEndsAt: 1 }`; `{ processingLockUntil: 1 }`.

### 21. `checkinevents` (`backend/models/CheckInEvent.js`)
- `_id`: ObjectId
- `ownerUserId`, `configurationId`, `checkInType` (`"manual"`, `"initial_enable"`, `"grace_recovery"`, `"review_cancellation"`)
- `idempotencyKey`: String | null (partial unique index `{ ownerUserId: 1, idempotencyKey: 1 }` preventing replay submissions)
- `checkedInAt`, `previousDueAt`, `newDueAt`, `clearedMissedEventId`, `cancelledReviewId`, `deviceLabel`, `createdAt`
- Indexes: `{ ownerUserId: 1, checkedInAt: -1 }`; partial unique `{ ownerUserId: 1, idempotencyKey: 1 }`.

### 22. `missedcheckinevents` (`backend/models/MissedCheckInEvent.js`)
- `_id`: ObjectId
- `ownerUserId`, `configurationId`, `scheduledDeadlineAt` (UTC)
- `idempotencyKey`: String (unique `<ownerUserId>:<scheduledDeadlineIso>`)
- `detectedAt`, `gracePeriodDays`, `gracePeriodEndsAt`
- `status`: Enum (`"grace_active"`, `"resolved_by_owner"`, `"cancelled_by_owner"`, `"escalated_to_review"`)
- `resolvedAt`, `emergencyReviewId`, `processingNotes`
- Indexes: unique `{ idempotencyKey: 1 }`; `{ ownerUserId: 1, detectedAt: -1 }`; `{ status: 1, gracePeriodEndsAt: 1 }`.

### 23. `emergencyreviews` (`backend/models/EmergencyReview.js`)
- `_id`: ObjectId
- `ownerUserId`, `configurationId`
- `missedCheckInEventId`: ObjectId (unique index — guarantees max 1 review per missed deadline)
- `idempotencyKey`: String (unique `review:<missedEventId>`)
- `status`: Enum (`"pending_emergency_review"`, `"cancelled"`, `"closed"`)
- `reason`, `missedCheckInAt`, `gracePeriodStartedAt`, `gracePeriodExpiredAt`, `initiatedAt`
- `ownerInstructionsSnapshot`, `eligibleContactsSnapshot` (`[{ trustedContactId, contactUserId, displayName, role, relationship }]`)
- `notificationsSentCount`, `cancelledAt`, `cancellationReason`, `cancelledByUserId`, `closedAt`
- Zero vault keys, Shamir shares, assets, or credentials.
- Indexes: unique `{ missedCheckInEventId: 1 }`; unique `{ idempotencyKey: 1 }`; `{ ownerUserId: 1, status: 1, initiatedAt: -1 }`; `{ "eligibleContactsSnapshot.contactUserId": 1, status: 1 }`.

### 24. `emergencyreviewresponses` (`backend/models/EmergencyReviewResponse.js`)
- `_id`: ObjectId
- `emergencyReviewId`, `ownerUserId`, `responderUserId`, `trustedContactId`
- `responseType`: Enum (`"acknowledged"`, `"status_note"`, `"needs_assistance"`), `note` (max 500 chars), `respondedAt`
- Indexes: unique `{ emergencyReviewId: 1, responderUserId: 1 }`.

### 25. `notificationdeliveryrecords` (`backend/models/NotificationDeliveryRecord.js`)
- `_id`: ObjectId
- `ownerUserId`, `configurationId`, `recipientUserId`, `recipientEmail`, `recipientRole`, `trustedContactId`, `channel` (`"email"`)
- `notificationType`: Enum (`"upcoming_checkin_reminder"`, `"missed_checkin_notice"`, `"grace_period_reminder"`, `"owner_emergency_review_notice"`, `"contact_emergency_review_notice"`, `"contact_review_cancelled_notice"`)
- `dedupKey`: String (unique index preventing duplicate alerts)
- `relatedMissedEventId`, `relatedReviewId`, `status` (`"pending"`, `"sent"`, `"failed"`, `"suppressed_cancelled"`, `"exhausted"`)
- `attempts`, `maxAttempts` (`3`), `nextAttemptAt`, `sentAt`, `lastErrorCode`
- Indexes: unique `{ dedupKey: 1 }`; `{ status: 1, nextAttemptAt: 1 }`; `{ ownerUserId: 1, createdAt: -1 }`; `{ relatedReviewId: 1, recipientUserId: 1, notificationType: 1 }`; `{ relatedMissedEventId: 1, status: 1 }`.

---

## Implemented Collections (Phase 7)

### 26. `emergencyaccesspolicies` (`backend/models/EmergencyAccessPolicy.js`)
- `ownerUserId` (unique ref `User`), `policyVersion` (monotonic `>= 1`), `enabled`, `eligibleContactIds`, `designatedVerifierContactIds`, `approvalThreshold`, `requireIndependentVerification: true`, `waitingPeriodDays` (`1 | 3 | 7 | 14 | 30`), `allowDuplicateActiveRequests`, `notificationPreferences`, `releaseScope` (`mode`, `allowedCategories`, `allowedAssetIds`, `excludedAssetIds`), `recoveryInstructions`.

### 27. `emergencyaccessrequests` (`backend/models/EmergencyAccessRequest.js`)
- `ownerUserId`, `policyId`, `vaultId`, `requesterContactId`, `requesterUserId`, `claimedEmergencyType` (`"death"` | `"incapacity"`), `reason`, `supportingInfo`, `linkedEmergencyReviewId` (informational only), `status` (`"pending_review"` | `"waiting_period"` | `"recovery_authorized"` | `"rejected"` | `"disputed"` | `"cancelled"`), `singleActiveLock` (partial unique), `idempotencyKey` (partial unique), `verification` (`status`, `outcome`, `method`, `evidenceSummary`, `reviewNotes`, `reviewerUserId`, `reviewedAt`, `legallyConclusive: false`), `approvalsCount`, `rejectionsCount`, `boundShareSetId`, `boundShareTargetType`, `boundReleaseKekVersion`, `boundPolicyVersion`, `boundVaultKeyVersion`, waiting/dispute/cancellation timestamps, `processingLockUntil`.

### 28. `emergencyaccessdecisions` (`backend/models/EmergencyAccessDecision.js`)
- `requestId`, `ownerUserId`, `trustedContactId`, `voterUserId`, `decision` (`"approve"` | `"reject"`), `reason`, `decidedAt`. Unique `{ requestId: 1, voterUserId: 1 }` and `{ requestId: 1, trustedContactId: 1 }`.

### 29. `emergencysharecontributions` (`backend/models/EmergencyShareContribution.js`)
- `requestId`, `ownerUserId`, `vaultId`, `shareSetId`, `shareTargetType`, `releaseKekVersion`, `vaultKeyVersion`, `contributorContactId`, `contributorUserId`, `sourceShareId`, `shareIndex`, `targetRecipientUserId`, `targetRecipientKeyId`, `targetRecipientKeyVersion`, `targetRecipientKeyFingerprint`, `ephemeralPublicKeySpkiB64`, `encryptedContributionCiphertext`, `encryptionIV`, `contributedAt`. Unique `{ requestId: 1, contributorUserId: 1 }` and `{ requestId: 1, shareIndex: 1 }`.

### 30. `emergencyassetkeygrants` (`backend/models/EmergencyAssetKeyGrant.js`)
- `_id`: ObjectId
- `ownerUserId`: ObjectId (ref `User`)
- `vaultId`: ObjectId (ref `Vault`)
- `assetId`: ObjectId (ref `DigitalAsset`)
- `releaseKekVersion`: Number (`>= 1`, must match current `Vault.releaseKekVersion`)
- `policyVersion`: Number (`>= 1`, must match current `EmergencyAccessPolicy.policyVersion`)
- `dekVersion`: Number (`>= 1`, matches `DigitalAsset.dekVersion` wrapped inside)
- `wrappedAssetDek`: String (Base64 AES-256-GCM wrapped asset DEK under `Emergency ReleaseKEK` with `DEP-EMERGENCY-GRANT-v1` AAD; never plaintext)
- `wrappingIV`: String (Base64 12-byte 96-bit CSPRNG IV)
- `encryptionAlgorithm`: Enum (`"AES-256-GCM"`)
- `status`: Enum (`"active"`, `"revoked"`, `"superseded"`)
- `revokedAt`: Date | null, `revocationReason`: String | null
- Indexes: `uniq_active_emergency_grant_per_owner_asset` partial unique on `{ ownerUserId: 1, assetId: 1 }` where `{ status: "active" }`; `{ ownerUserId: 1, releaseKekVersion: 1, policyVersion: 1, status: 1 }`; `{ assetId: 1, status: 1 }`.

# Phase 7 — Emergency Access & Controlled Inheritance Workflow

> **Strict Security Boundary:** Phase 7 connects Trusted Contacts, Verified Recipient ECDH P-256 PKI, Client-Side Shamir's Secret Sharing, Per-Asset DEK Vault encryption, and Dead-Man's Switch reviews under strict backend authorization gates and genuine cryptographic isolation. Owner global `VMK` never leaves owner control, Phase 7 shares protect ONLY a separate random 256-bit `Emergency ReleaseKEK`, excluded assets receive zero DEK grants, missed check-ins/reviews **never** verify incapacity/death, and emergency recovery **never** grants legal ownership transfers of bank accounts, subscriptions, or third-party services.

---

## 1. End-to-End Authorization Pipeline

```mermaid
flowchart LR
    A[Eligible Contact Initiates Request] --> B[Pending Review]
    B --> C{Independent Verification Passed?}
    B --> D{Distinct Approvals >= Threshold?}
    C -->|Failed| R1[Rejected / Halted]
    D -->|Reject Vote| R1
    C -->|Passed| E[Verify & Quorum Check]
    D -->|Approved| E
    E -->|Both True| F[Mandatory Waiting Period]
    F -->|Owner Cancel / Contact Dispute| R2[Cancelled / Disputed]
    F -->|Now >= waitingPeriodEndsAt| G[Recovery Authorized]
    G --> H[>= Shamir Threshold ReleaseKEK ECIES Contributions]
    H --> I[Target Browser Reconstructs ReleaseKEK Only in RAM]
    I --> J[Unwrap Permitted DEK Grants -> Decrypt Permitted v2 Assets & Files]
```

Every gate is re-verified independently on the server (`verifyRecoveryPrerequisites`):
1. Owner's `EmergencyAccessPolicy` exists and `enabled === true`.
2. Request is valid and `requesterContact` remains active and eligible.
3. `verification.status === "verified"` (`outcome === "passed"`), reviewed by a currently authorized non-requester verifier (`legallyConclusive: false`).
4. Live distinct non-requester active eligible `"approve"` count meets `approvalThreshold` with zero `"reject"` decisions.
5. Waiting period elapsed server-side (`now >= waitingPeriodEndsAt`).
6. Request has not been cancelled, rejected, or disputed.
7. Active `Vault` has initialized non-expired `Emergency ReleaseKEK` (`!releaseKekRotationRequired`), active `KeyShareSet` uses `shareTargetType === "emergency_release_kek"` matching `releaseKekVersion` & `vaultKeyVersion`, and legacy `"vault_master_key"` share sets are blocked.

---

## 2. Database Models & Extensions

1. **`EmergencyAssetKeyGrant` (`emergencyassetkeygrants`):** Version-bound AES-256-GCM grants (`DEP-EMERGENCY-GRANT-v1`) wrapping individual permitted v2 asset DEKs under `Emergency ReleaseKEK`, indexed uniquely per `{ ownerUserId, assetId }` while `status: "active"` and validated against `(releaseKekVersion, policyVersion, dekVersion)`. Excluded or narrowed assets have zero active grants.
2. **`EmergencyAccessPolicy` (`emergencyaccesspolicies`):** Unique `ownerUserId`; holds monotonic `policyVersion`, `enabled`, `eligibleContactIds`, `designatedVerifierContactIds`, separate `approvalThreshold`, `requireIndependentVerification: true`, `waitingPeriodDays`, `allowDuplicateActiveRequests`, `notificationPreferences`, `releaseScope` (`mode`, `allowedCategories`, `allowedAssetIds`, `excludedAssetIds`), and `recoveryInstructions`.
3. **`EmergencyAccessRequest` (`emergencyaccessrequests`):** Lifecycle status (`pending_review`, `waiting_period`, `recovery_authorized`, `rejected`, `disputed`, `cancelled`), `singleActiveLock` partial unique index, `idempotencyKey` replay index, verification metadata, bound `shareTargetType`/`releaseKekVersion`/`policyVersion`/`boundShareSetId`/`boundVaultKeyVersion`, waiting timestamps, and cancellation/dispute metadata.
4. **`EmergencyAccessDecision` (`emergencyaccessdecisions`):** Unique `{ requestId, voterUserId }` and `{ requestId, trustedContactId }` enforcement guaranteeing one vote per distinct contact.
5. **`EmergencyShareContribution` (`emergencysharecontributions`):** ECIES-wrapped (`DEP-EMERGENCY-CONTRIB-ECIES-v2`) Shamir `ReleaseKEK` share contributions scoped to `(requestId, shareSetId, releaseKekVersion, targetRecipientUserId)` with unique `{ requestId, contributorUserId }` and `{ requestId, shareIndex }` constraints — preventing multi-share abuse and never storing plaintext shares.
6. **Extensions (`Vault`, `DigitalAsset`, `VaultFile`, `KeyShareSet`, `RecoveryConfiguration`, Audit & Notifications):**
   - `Vault`: Tracks `encryptionSchemaVersion`, `wrappedEmergencyReleaseKek`, `releaseKekIv`, `releaseKekVersion`, `releaseKekVaultKeyVersion`, and `releaseKekRotationRequired`.
   - `DigitalAsset` & `VaultFile`: Tracks `keyFormatVersion` (`1` legacy VMK, `2` unique 256-bit per-asset DEK), `ownerWrappedDek`, `ownerDekIv`, `ownerDekVaultKeyVersion`, `dekVersion`, `migrationState`, and crash-safe `pendingMigrationFiles` / `legacyFileLocation`.
   - `KeyShareSet`: Separates `"vault_master_key"` vs `"emergency_release_kek"` (`{ ownerUserId, shareTargetType }` active partial unique index).
   - `TrustedContactAuditLog` & `NotificationDeliveryRecord`: Added `VAULT_ASSET_MIGRATED_V2`, `RELEASE_KEK_*`, `EMERGENCY_GRANT*`, and `EMERGENCY_REQUEST_REEVALUATED` records.

---

## 3. API Endpoints (`/api/vault/release-kek`, `/api/vault/migration`, `/api/emergency-access`)

- `PUT /api/vault/release-kek` (`requireVaultUnlock`, `requireRecentAuth`): Initializes or stores VMK-wrapped `Emergency ReleaseKEK` envelope.
- `GET /api/vault/migration/status`, `POST /api/vault/migration/assets/:assetId/prepare`, `POST .../stage-file/:fileId`, `POST .../commit`, `POST .../confirm`, `POST .../rollback`: Verification-gated crash-safe `v1 -> v2` migration preserving complete pre-commit `v1` snapshots (`pendingMigrationBackup` & `legacyFileLocation`) until client decryption confirmation succeeds, with automatic rollback restoration on failed verification.
- `GET /api/emergency-access/policy` (`requireVaultUnlock`): Owner policy, migration posture, `ReleaseKEK` & grant alignment overview, Shamir status, and encrypted assets.
- `PUT /api/emergency-access/policy` (`requireVaultUnlock`, `requireRecentAuth`): Updates owner policy rules, increments `policyVersion`, revokes stale grants & sets `releaseKekRotationRequired` on narrowing/exclusions, and re-evaluates active requests.
- `POST /api/emergency-access/grants/sync` (`requireVaultUnlock`, `requireRecentAuth`): Synchronizes explicit permitted v2 `EmergencyAssetKeyGrant` records for current `(releaseKekVersion, policyVersion)` (rejecting excluded/legacy assets).
- `POST /api/emergency-access/release-key/rotate` (`requireVaultUnlock`, `requireRecentAuth`): Atomically rotates VMK-wrapped `Emergency ReleaseKEK`, clears stale grants, inserts new permitted v2 grants, supersedes prior emergency share sets, and invalidates in-flight contributions.
- `GET /POST /api/emergency-access/requests`, `GET /api/emergency-access/requests/:requestId` (`requireAppUnlock`): Redacts `recoveryInstructions` and keeps UI contribution/unlock flags false prior to `recovery_authorized`.
- `POST /api/emergency-access/requests/:requestId/{verification,decisions,cancel,dispute}` (`requireAppUnlock`, `requireRecentAuth` on cancel): Enforce independent verification, approval quorum, waiting period extension re-evaluation, cancellation, and disputes.
- `GET /POST .../recovery/my-share`, `.../recovery/contribute`, `POST .../recovery/unlock-package`, `GET .../vault/assets/:assetId/files/:fileId`: Enforces active `emergency_release_kek` ShareSet (`409 LEGACY_VMK_SHARE_SET_FORBIDDEN` otherwise), strips `ownerWrappedDek`/`ownerDekIv` via `toEmergencyRecoveryObject()`, delivers ONLY active `(releaseKekVersion, policyVersion)` grants & permitted v2 assets, and requires active grants on file downloads.

---

## 4. Cryptographic Recovery & Known Limitations

- **True Asset-Level Cryptographic Isolation:** Excluded and out-of-policy v2 assets have zero `EmergencyAssetKeyGrant` records, owner `ownerWrappedDek` envelopes remain private under owner `VMK` and omitted from emergency payloads, and reconstructing `Emergency ReleaseKEK` cannot unwrap or decrypt excluded ciphertexts even if an attacker obtains raw MongoDB documents.
- **Zero Server Plaintext & RAM Lifecycle:** Participant and contribution ciphertexts wrap shares with single-use ECDH P-256 + HKDF-SHA256 + AES-256-GCM (`DEP-SHAMIR-ECIES-v2` / `DEP-EMERGENCY-CONTRIB-ECIES-v2`). Recipients reconstruct a non-extractable `ReleaseKEK` strictly in browser RAM, unwrap permitted DEKs with `extractable: false`, track downloaded `blob:` URLs via `trackObjectUrl` for prompt revocation, and clear recovered RAM state on manual seal, unmount, App Lock engagement, 5-minute idle timeout, or 60-second session expiry detection. Standard browser JS still cannot guarantee GC erasure of immutable JS strings.
- **Scope Tightening & Non-Retroactivity:** Removing an asset from permitted scope triggers grant revocation and requires rotating `ReleaseKEK` + regenerating emergency shares; while server APIs block old shares and old requests, cryptographic key rotation cannot erase plaintext copies an authorized recipient previously decrypted or stored offline prior to rotation.
- **Manual Verification Model:** No external civil, hospital, or government registry APIs are integrated; manual non-requester verification provides explicit accountability without claiming legal conclusiveness.

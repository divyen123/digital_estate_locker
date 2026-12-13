# Security Architecture & Design — Digital Estate Planner

## 1. Implementation Status Matrix

| Control / Feature | Status | Phase |
| :--- | :--- | :--- |
| Environment variable isolation (`.env` excluded from Git) | **Implemented** | Phase 1 |
| Origin-restricted credentialed CORS (`FRONTEND_URL` + `X-App-Unlock-Token`) | **Implemented** | Phase 1–3 |
| HTTP security headers via `helmet` | **Implemented** | Phase 1–2 |
| Safe error masking (`NODE_ENV`) & truthful DB health | **Implemented** | Phase 1 |
| Argon2id password & OTP hashing | **Implemented** | Phase 2 |
| Server-side MongoDB sessions (`express-session` + `connect-mongo`) | **Implemented** | Phase 2 |
| Email verification & password reset (hashed single-use tokens) | **Implemented** | Phase 2 |
| Unrecognized-device email OTP & trusted-device cookie management | **Implemented** | Phase 2 |
| Double-submit CSRF protection (`csrf-csrf`) & Origin checks | **Implemented** | Phase 2 |
| Route-level rate limiting (`express-rate-limit`) | **Implemented** | Phase 2–3 |
| WebAuthn / Passkeys (`FIDO2` via `@simplewebauthn/server` & `@simplewebauthn/browser`) | **Implemented** | Phase 3 |
| Six-digit PIN App Lock fallback (Argon2id + progressive cooldowns) | **Implemented** | Phase 3 |
| Backend-enforced `AppUnlockGrant` (`requireAppUnlock`, inactivity & manual lock) | **Implemented** | Phase 3 |
| Recent password re-authentication (`requireRecentAuth`) | **Implemented** | Phase 3 |
| AES-256-GCM client-side vault encryption (`Vault`, `DigitalAsset`, `VaultFile`) | **Implemented** | Phase 4 |
| Separate Vault Passphrase Argon2id (`hash-wasm`) key wrapping & rewrap rotation | **Implemented** | Phase 4 |
| Private encrypted document uploads (magic bytes, ciphertext disk blobs, `nosniff`) | **Implemented** | Phase 4 |
| Shamir's Secret Sharing (`t-of-n` threshold client-side splitting via `shamir-secret-sharing`) | **Implemented** | Phase 5 |
| Trusted-contact invitations, role permissions & immutable audit logs | **Implemented** | Phase 5 |
| Verified ECDH P-256 recipient public-key PKI & ECIES share wrapping | **Implemented** | Phase 5 |
| Dead-Man's Switch liveness check-ins, grace periods & emergency reviews | **Implemented** | Phase 6 |
| Emergency access policy, independent verification, quorum & cryptographically isolated ReleaseKEK Shamir recovery | **Implemented** | Phase 7 |

---

## 2. Implemented Security Controls (Phases 1–3)

1. **Password Security (`backend/services/passwordService.js`):**
   - Uses `argon2.argon2id` (`memoryCost: 65536`, `timeCost: 3`, `parallelism: 1`) with automatic CSPRNG salts.
   - Enforces min 8 / max 128 characters + complexity without silent truncation.
   - Uses dummy Argon2id verification on nonexistent login emails and unconfigured PIN probes to mitigate timing side channels.
2. **Token, OTP & Constant-Time Digest Verification (`backend/utils/crypto.js`):**
   - Verification, password reset, trusted-device, pending-challenge, and App Unlock tokens use 256-bit `crypto.randomBytes(32)` and only SHA-256 hashes persist in MongoDB.
   - Unlock grant comparisons verify token digests and session-binding digests (`sha256(req.sessionID)`) using `crypto.timingSafeEqual`.
   - 6-digit OTPs use `crypto.randomInt`, are hashed with Argon2id, expire in 5 minutes, allow max 5 failed attempts, and are atomically consumed (`consumedAt`).
3. **Server-Side Sessions & Cookies (`backend/config/security.js`, `backend/services/sessionService.js`):**
   - Stored in MongoDB via `connect-mongo`; `MemoryStore` is never used.
   - `req.session.regenerate()` prevents session fixation on login and device verification.
   - All cookies use `HttpOnly`, `SameSite=Lax`, `Path=/`, `Secure` in production, and `__Host-` prefixes in production.
4. **App Lock & Biometric WebAuthn (`backend/services/appLockService.js`, `backend/services/webauthnService.js`, `backend/middleware/requireAppUnlock.js`):**
   - App Lock is cleanly separated from Phase 2 account authentication: locking revokes `AppUnlockGrant` records while keeping the login session intact (`401 APP_LOCK_REQUIRED` vs `401 UNAUTHENTICATED`).
   - WebAuthn ceremonies enforce `userVerification: "required"`, RP ID and origin checks, session-bound single-use 5-minute challenges, and clone/replay protection via signature counter strategy (allowing stationary `0` counters on synced platform passkeys while rejecting decremented non-zero counters).
   - Zero biometric images or raw templates are collected or stored—only COSE public keys and non-sensitive authenticator metadata reside in MongoDB.
   - Six-digit fallback PINs are hashed with Argon2id, strictly validated, protected by IP rate limiters plus progressive temporary lockouts (`15s -> 1m -> 5m -> 15m` starting at 4 consecutive failures), and reset failure counts only after valid verification.
   - Unlock tokens live strictly in frontend JavaScript RAM (`X-App-Unlock-Token`), never in `localStorage`, `sessionStorage`, `IndexedDB`, or cookies, ensuring page loads, refreshes, and new tabs always start locked.
5. **Lifecycle & Revocation Coupling (`authController.js`, `securityController.js`):**
   - Password reset, global session revocation, individual session revocation, remote trusted-device revocation, current trusted-device revocation, and logout revoke matching `AppUnlockGrant` records so unlock grants can never outlive their parent session or trust boundary.

6. **Zero-Plaintext Digital Asset Vault & Per-Asset DEK Hierarchy (`vaultKeyService.js`, `vaultCryptoService.js`, `vaultController.js`, `assetController.js`, `vaultMigrationController.js`):**
   - A cryptographically random 256-bit Owner Vault Master Key (`VMK`) is generated strictly in the browser via `crypto.getRandomValues` and wrapped with a non-extractable AES-256-GCM wrapping key derived from a separate Vault Passphrase via `hash-wasm` Argon2id (`memoryCost: 65536` KiB / 64 MiB, `timeCost: 3`, `parallelism: 1`, `hashLength: 32`, unique random salt).
   - Every new `v2` digital asset receives its own random 256-bit Data Encryption Key (`assetDEK`) generated in Web Crypto. The owner encrypts asset titles, payloads, filenames, and document blobs under that unique `assetDEK` (`encryptionVersion: 2`), and wraps `assetDEK` under the owner `VMK` (`ownerWrappedDek`, AAD `DEP-OWNER-DEK-v1|...`). Legacy `v1` records remain readable/editable cleanly alongside crash-safe resumable `v1 -> v2` migration.
   - Server pre-allocates `assetId`, `fileId`, and `shareSetId` values signed with HMAC-SHA256 (`allocationToken`) so Web Crypto AES-256-GCM encryption binds every ciphertext via Additional Authenticated Data (`AAD`). Distinct CSPRNG 96-bit IVs are enforced per wrapped key and field.
   - Plaintext asset names, fields, filenames, passphrases, raw VMKs, raw DEKs, and raw ReleaseKEKs never touch the API or MongoDB; active RAM keys, unwrapped DEK maps, and tracked Object URLs are cleared whenever Vault locks, App Lock locks/expires, an emergency viewer is idle for 5 minutes or loses session auth, the page reloads, or the user logs out.
   - Vault routes strictly require both an authenticated Phase 2 session (`requireAuth`) and an enabled, currently unlocked Phase 3 App Lock (`requireVaultUnlock`).

7. **Trusted Contacts, Verified ECDH PKI & Client-Side Shamir Key Sharing (`recipientKeyService.js`, `shamirShareService.js`, `trustedContactController.js`, `recipientKeyController.js`, `recoveryController.js`):**
   - Invitation tokens use 256-bit `crypto.randomBytes`, persist solely as SHA-256 hashes under a partial unique index, expire cleanly, enforce single-use atomic consumption, and verify that the authenticated account email strictly matches `invitedEmail`.
   - Role permissions (`trusted_contact`, `recovery_participant`, `emergency_contact`) are enforced strictly server-side; contacts cannot modify their own roles, emergency contacts are blocked from share retrieval, and unrelated accounts are completely isolated.
   - Each recovery participant generates an ECDH P-256 keypair inside their browser, verifies possession against an ephemeral server ECDH + HKDF-SHA256 + AES-256-GCM challenge, and Argon2id-wraps their PKCS8 private key prior to backup storage (zero plaintext private keys touch the backend).
   - Vault owners split their in-RAM VMK via `shamir-secret-sharing` (`t`-of-`n`, default **3-of-5**, minimum threshold `2`) and encrypt each share strictly to its intended recipient's ECDH public key using single-use ephemeral ECDH + HKDF-SHA256 + AES-256-GCM with AAD binding `vaultId`, `ownerUserId`, `recipientUserId`, `recipientKeyFingerprint`, `shareSetId`, `shareIndex`, and `vaultKeyVersion`.
   - Contact removals, participant role demotions, recipient key rotations, or threshold changes automatically invalidate active share sets and require full share regeneration. All operations append zero-secret entries to `TrustedContactAuditLog`.

8. **Dead-Man's Switch, Check-In Replay Defense & Controlled Emergency Review (`deadMansSwitchService.js`, `deadMansSwitchSchedulerService.js`, `deadMansSwitchNotificationService.js`, `emergencyReviewController.js`):**
   - Scheduled check-ins support `7`, `14`, `30`, `60`, and `90` day UTC intervals with `7`, `14`, or `30` day post-miss grace periods (`[3, 1, 0]` day reminders default).
   - Check-ins verify `requireAuth` + `requireAppUnlock` and reject duplicate/replayed `idempotencyKey` submissions (`409 DUPLICATE_CHECK_IN`). Schedule changes, enable/disable, and review cancellation require `requireRecentAuth`.
   - Background evaluation claims records atomically via `processingLockUntil`, deduplicates events with unique `idempotencyKey` / `dedupKey` indexes, caps batch sizes (`50`), and enforces cancellation guards so retries never fire after cancellation.
   - Missing check-ins and grace expirations **never** reconstruct the VMK, distribute Shamir shares, decrypt vault assets, or broaden `recovery_participant` permissions. Only active `emergency_contact` contacts and explicitly owner-opted contacts (`receiveEmergencyNotifications: true`) receive status notices and review acknowledgement access.

9. **Emergency Access Policy, Independent Verification, Multi-Party Approval & Cryptographic ReleaseKEK Recovery (`emergencyAccessService.js`, `emergencyAccessController.js`, `shamirShareService.js`):**
   - Owner emergency policy cleanly separates emergency approval quorum from Shamir `t-of-n` reconstruction threshold, requires `eligibleContactIds.length >= approvalThreshold + 1` (preventing self-approval deadlocks), enforces explicit non-blanket release modes (`selected_categories`, `selected_assets`, `categories_plus_assets`), and gives `excludedAssetIds` absolute precedence over allowlists.
   - A dedicated random 256-bit `Emergency ReleaseKEK` (never equal to or derived from owner `VMK`) is split across `emergency_release_kek` Shamir shares (`DEP-SHAMIR-ECIES-v2`). Legacy `vault_master_key` shares are strictly blocked (`409 LEGACY_VMK_SHARE_SET_FORBIDDEN`) from emergency recovery. Permitted v2 asset DEKs are explicitly wrapped under `Emergency ReleaseKEK` (`EmergencyAssetKeyGrant`), while excluded assets have zero grants and remain undecryptable even with direct MongoDB ciphertext + `ReleaseKEK` access.
   - Narrowing scope or excluding previously permitted assets immediately revokes stale grants, marks `Vault.releaseKekRotationRequired = true`, invalidates active emergency share sets, and blocks stale recovery until the owner rotates `ReleaseKEK` and regenerates emergency shares. Extending `waitingPeriodDays`, changing `designatedVerifierContactIds`, or removing contacts re-evaluates active requests and demotes non-qualifying requests cleanly.
   - Dead-Man's Switch missed check-ins, grace expiration, and Phase 6 `EmergencyReview` acknowledgements never satisfy `verification.status === "verified"`; independent manual verification (`legallyConclusive: false`) is strictly required from a non-requester authorized verifier.
   - Recovery participants re-wrap their decrypted Shamir share locally via ephemeral ECDH P-256 + HKDF-SHA256 + AES-256-GCM to a single authorized target recipient's verified key (`DEP-EMERGENCY-CONTRIB-ECIES-v2`); target browsers reconstruct ONLY a non-extractable `Emergency ReleaseKEK` `CryptoKey` in RAM, unwrap ONLY authorized `EmergencyAssetKeyGrant` envelopes, and decrypt permitted v2 records and attachments.

---

## 3. Honest Architectural Security Boundaries

- **Legacy `v1` Migration Boundary:** Unmigrated `v1` assets share the pre-upgrade VMK envelope and cannot enforce cryptographic per-asset exclusions until migrated via `/api/vault/migration` to `v2` per-asset DEKs; legacy `v1` records are omitted from Phase 7 `EmergencyAssetKeyGrant` distribution cleanly.
- **Browser JavaScript Memory Caveat:** Mutable `Uint8Array`/`ArrayBuffer` key copies are zeroed via `.fill(0)` in `finally` blocks, Web Crypto `CryptoKey` objects mark `extractable: false` after import where feasible, and Object URLs are revoked promptly; however, standard browser JavaScript cannot deterministically scrub V8 immutable strings or transient garbage-collected buffers.
- **Non-Retroactive Key Disclosure Caveat:** Rotating `Emergency ReleaseKEK` and regenerating shares immediately blocks any future server-mediated use of older share sets, grants, or requests, but cannot erase plaintext data or key material already decrypted or copied offline by an authorized recipient prior to rotation.

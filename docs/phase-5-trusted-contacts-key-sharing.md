# Phase 5 — Trusted Contacts & Secure Key Sharing

> **Strict Phase Boundary:** Phase 5 establishes verified **Trusted Contacts**, role-based permissions, recipient **ECDH P-256 public-key infrastructure**, configurable quorum thresholds (default **3-of-5**), client-side **Shamir's Secret Sharing** over the Phase 4 Vault Master Key (`VMK`), share versioning/revocation, and immutable audit logging. **Dead-Man's Switch check-ins, incapacitation/death verification, automated quorum approvals, and live emergency vault reconstruction/release remain unimplemented future phases.**

---

## 1. Trusted Contact Lifecycle & Invitation Security

### Lifecycle States
- `pending` -> time-limited (7 days default via `CONTACT_INVITATION_TTL_MS`), single-use cryptographic invitation awaiting recipient action.
- `accepted` -> verified `TrustedContact` created (`status: "active"`); owner notified via email.
- `declined` -> recipient explicitly declined; token cleared (`tokenHash: null`); owner notified.
- `expired` -> deadline elapsed; expired automatically on inspection or owner refresh (`INVITATION_EXPIRED` audit entry).
- `revoked` -> owner invalidated pending invitation prior to acceptance (`INVITATION_REVOKED`).

### Security Protections
- **Registered Email Matching & Anti-Self-Invite:** Owner cannot invite their own email (`400 CANNOT_INVITE_SELF`) or duplicate pending/active contacts (`409`). Target accounts must be active and email-verified.
- **Cryptographic Token Handling:** Server generates a 32-byte random hex token (`crypto.randomBytes`), persists only its SHA-256 digest (`ContactInvitation.tokenHash`, indexed under partial unique index `tokenHash: { $type: "string" }`), and sends the single-use verification link via Nodemailer.
- **Identity Verification on Response:** Unauthenticated users attempting to open `/invitations/respond?token=...` are routed through `/login` (preserving return path & query token cleanly across Phase 2 new-device OTP) and locked App Lock screens if enabled. Server routes `POST /api/trusted-contacts/invitations/inspect`, `/accept`, and `/decline` enforce `req.user.email === invitation.invitedEmail` (`403 INVITATION_EMAIL_MISMATCH` without revealing vault or owner info on mismatch) and consume tokens atomically with `findOneAndUpdate`.
- **Resend Rotation:** `POST /api/trusted-contacts/invitations/:id/resend` issues a brand-new 256-bit token hash and fresh TTL, immediately invalidating earlier links.

---

## 2. Role Permissions & Server Enforcement

| Role | Purpose | Can Receive Encrypted Share? | Can Self-Modify Role? |
| :--- | :--- | :--- | :--- |
| **Trusted Contact** (`trusted_contact`) | Verified general estate contact | **No** | **No** |
| **Recovery Participant** (`recovery_participant`) | Eligible quorum share holder once verified recipient key is registered | **Yes** (only their own assigned encrypted share) | **No** |
| **Emergency Contact** (`emergency_contact`) | Designated recipient for future emergency notifications | **No** (`403 SHARE_ACCESS_DENIED`) | **No** |

Every contact, key directory, threshold, and share route checks `ownerUserId: req.user._id` or `recipientUserId: req.user._id` on the backend. Removing or demoting a contact requires `requireVaultUnlock` + `requireRecentAuth` (`<= 5 min` password verification).

---

## 3. Recipient Public-Key Infrastructure (`ECDH P-256`)

To guarantee private decryption keys stay strictly under each recipient's own control while remaining usable across sessions:

1. Recipient generates an **ECDH P-256** (`namedCurve: "P-256"`) keypair in browser Web Crypto (`frontend/src/services/recipientKeyService.js`).
2. Recipient submits `publicKeySpkiB64` to `POST /api/keys/recipient/challenge`. Server validates ASN.1 SPKI `prime256v1`, computes SHA-256 `keyFingerprint`, derives an ephemeral server ECDH shared secret -> HKDF-SHA256 -> AES-256-GCM encrypted random 32-byte challenge, and saves only `hashToken(challengeSecret)`.
3. Browser decrypts the challenge locally using the recipient's in-RAM **private key** to prove key possession.
4. Browser derives a wrapping key from the recipient's chosen **Key Protection Passphrase** via `hash-wasm` **Argon2id** (`64 MiB`, `timeCost: 3`, `parallelism: 1`, random 16-byte salt) and wraps the PKCS8 private key via AES-256-GCM bound to AAD `DEP-RECIPIENT-PRIVKEY-v1|<userId>|<keyVersion>|<keyFingerprint>`.
5. `POST /api/keys/recipient` (or `/rotate`) consumes the single-use challenge after verifying `requireRecentAuth` and saves the **public key + encrypted private-key backup envelope**—zero plaintext private keys touch the backend.

Rotating a key increments `keyVersion`, marks the prior key `"superseded"`, and automatically invalidates active share sets referencing that contact so owners must regenerate shares encrypted to the rotated public key.

```mermaid
sequenceDiagram
    actor Contact as Verified Contact
    participant Browser as Browser WebCrypto and hash-wasm
    participant API as Express Keys API
    participant DB as MongoDB recipientpublickeys

    Contact->>Browser: Enter Key Protection Passphrase
    Browser->>Browser: Generate ECDH P-256 keypair in RAM
    Browser->>API: POST /api/keys/recipient/challenge with SPKI publicKey
    API-->>Browser: Ephemeral ECDH publicKey + AES-GCM encrypted challenge nonce
    Browser->>Browser: Derive ECDH + HKDF AES key in RAM and decrypt proof
    Browser->>Browser: Derive Argon2id KEK and AES-GCM wrap PKCS8 privateKey
    Browser->>API: POST /api/keys/recipient with proofB64 + wrappedPrivateKey + recentAuth
    API->>API: Verify proofB64 against challenge hash in constant time
    API->>DB: Save RecipientPublicKey (no plaintext private key)
    API-->>Browser: 201 Created verified key vN
```

---

## 4. Shamir's Secret Sharing & Share Encryption Design

- **Library:** Uses audited **`shamir-secret-sharing`** (`split` / `combine` over GF(256) with Web Crypto CSPRNG). No custom secret-splitting math was invented.
- **Default & Supported Thresholds:** Defaults to **3-of-5** (`RECOVERY_DEFAULT_THRESHOLD = 3`, `RECOVERY_DEFAULT_PARTICIPANTS = 5`). Supports `2 <= requiredThreshold <= totalParticipants <= 12` (presets: `2-of-3`, `3-of-4`, `3-of-5`, `4-of-6`, `4-of-7`). Only accepted contacts with role `recovery_participant` and an active verified `RecipientPublicKey` can be included.
- **Client-Side Split & Per-Recipient Encryption Workflow (`frontend/src/services/shamirShareService.js`):**
  1. Owner unlocks Phase 3 App Lock + Phase 4 Vault (unwrapping the 256-bit `VMK` into RAM only).
  2. Owner calls `POST /api/recovery/share-sets/prepare` (`requireRecentAuth`) to obtain an HMAC-signed `shareSetId` (`allocationToken`) and authoritative `vaultId` + `vaultKeyVersion`.
  3. Browser temporarily exports raw 32-byte VMK, runs `split(rawVmkBytes, N, T)`, and **immediately zeroes `rawVmkBytes` (`fill(0)`)**.
  4. For each participant `i` (`shareIndex = i + 1`):
     - Generates a single-use sender ephemeral **ECDH P-256** keypair.
     - Derives 256-bit shared secret against participant's verified `publicKeySpkiB64`.
     - Derives AES-256-GCM encryption key via **HKDF-SHA256** (`info: DEP-SHAMIR-ECIES-v1|<shareSetId>|<shareIndex>|<recipientUserId>|<vaultKeyVersion>`).
     - Encrypts `shares[i]` with fresh 96-bit `encryptionIV` and strict AAD:
       `DEP-SHAMIR-SHARE-v1|<vaultId>|<ownerUserId>|<recipientUserId>|<recipientKeyFingerprint>|<shareSetId>|<shareIndex>|<vaultKeyVersion>`
     - Immediately zeroes plaintext `shares[i]` in memory.
  5. Browser submits `{ shareSetId, allocationToken, threshold, vaultKeyVersion, shares }` to `POST /api/recovery/share-sets`.
- **Database Guarantees:** Server verifies `allocationToken`, checks `vaultKeyVersion === vault.keyVersion`, verifies every `trustedContactId` is an active verified `recovery_participant` with matching active `RecipientPublicKey`, verifies distinct IVs, marks prior active share sets `"superseded"`, persists `KeyShareSet` + `EncryptedKeyShare` records, and clears `RecoveryConfiguration.needsRegeneration`. Plaintext shares and raw VMK never touch the backend.

```mermaid
sequenceDiagram
    actor Owner
    participant Browser as Browser shamir-secret-sharing and ECDH
    participant API as Express Recovery API
    participant DB as MongoDB KeyShareSet and EncryptedKeyShare

    Owner->>Browser: Click Generate Encrypted Key Shares (Vault unlocked)
    Browser->>API: POST /api/recovery/share-sets/prepare (with recentAuth)
    API-->>Browser: Pre-allocated shareSetId, vaultId, vaultKeyVersion, HMAC allocationToken
    Browser->>Browser: Export RAM VMK -> split into N shares -> zero VMK bytes
    loop For each verified Recovery Participant i
        Browser->>Browser: Ephemeral ECDH P-256 + HKDF-SHA256 + AES-256-GCM with full context AAD
        Browser->>Browser: Zero plaintext share[i] bytes
    end
    Browser->>API: POST /api/recovery/share-sets (ciphertexts + unique IVs)
    API->>DB: Supersede prior active set and store active KeyShareSet + EncryptedKeyShare docs
    API-->>Browser: 201 Created shareSet metadata (never returns raw share bytes)
```

---

## 5. Share Versioning, Revocation & Limitations

- Every share set carries its own `shareSetId`, `vaultKeyVersion`, `threshold`, `totalShares`, `participantRefs`, and `status` (`active`, `superseded`, `revoked`).
- Whenever a participant is removed, changed away from `recovery_participant`, rotates their recipient public key, or the owner changes threshold/participant selections:
  1. Active `KeyShareSet` and child `EncryptedKeyShare` documents immediately transition to `revoked` or `superseded`.
  2. `RecoveryConfiguration.needsRegeneration` flips to `true`.
  3. Recipient share endpoints (`GET /api/recovery/shares/my*`) reject inactive sets with `403 SHARE_SET_INACTIVE` and demoted contacts with `403 SHARE_ACCESS_DENIED`.
  4. Owner regenerates fresh Shamir shares from their existing `VMK` without touching existing Vault assets.
- **Explicit Security Limitation:** Revoking a share set or removing a trusted contact prevents future server-coordinated recovery with the revoked set, **but cannot remotely erase ciphertext or share secrets that a recipient previously retrieved or copied locally before revocation**. When removing an active Recovery Participant raises real insider suspicion, rotating the underlying asset encryption key in a dedicated future migration or taking external protective measures may be required.

---

## 6. Security Assumptions & Known Limitations

- **Client Runtime Trust Boundary:** Splitting and ECDH encryption execute in browser JavaScript; a compromised client device, malicious extension, or XSS script present during Vault Unlock or Share Generation could observe plaintext RAM VMK or shares transiently before `fill(0)`.
- **No Recovery Orchestration Yet:** Phase 5 explicitly stops after secure distribution and management of encrypted shares; liveness monitoring (`Dead-Man's Switch`), death/incapacity verification, and quorum-triggered share reconstruction remain reserved for future phases.
- **Key Protection Passphrase Caution:** Recipients who lose their **Key Protection Passphrase** cannot unwrap their server-stored PKCS8 key backup and must rotate their public key (`/recovery-key`), prompting vault owners to regenerate that share set.

---

## 7. API Endpoints Summary (Phase 5)

**Trusted Contacts (`/api/trusted-contacts`)**
- `POST /invitations` — Send single-use contact invitation (`requireVaultUnlock`)
- `GET /invitations` — List sent invitations + auto-expire overdue items (`requireVaultUnlock`)
- `POST /invitations/:invitationId/resend` — Issue fresh single-use token (`requireVaultUnlock`)
- `POST /invitations/:invitationId/revoke` — Revoke pending/expired invitation (`requireVaultUnlock`)
- `POST /invitations/inspect`, `/invitations/accept`, `/invitations/decline` — Email-verified single-use response (`requireAuth`, `requireAppUnlock`)
- `GET /incoming` — List incoming estates trusting `req.user._id` + pending invite count (`requireAuth`, `requireAppUnlock`)
- `GET /audit-logs` — Owner immutable audit log (`requireVaultUnlock`)
- `GET /`, `GET /:contactId`, `PATCH /:contactId` (`requireRecentAuth`), `DELETE /:contactId` (`requireRecentAuth`)

**Recipient Public Keys (`/api/keys`)**
- `GET /recipient/me` — Own wrapped key envelope & fingerprint (`requireAuth`, `requireAppUnlock`)
- `POST /recipient/challenge` — Issue ECDH proof-of-possession challenge (`requireAuth`, `requireAppUnlock`)
- `POST /recipient`, `POST /recipient/rotate` — Register/rotate verified keypair (`requireAuth`, `requireAppUnlock`, `requireRecentAuth`)
- `GET /recipient/eligible` — List active verified public keys strictly for owner's Recovery Participants (`requireVaultUnlock`)

**Recovery Configuration & Share Sets (`/api/recovery`)**
- `GET /configuration` — Read config (3-of-5 default), eligible participants, active/recent share sets (`requireVaultUnlock`)
- `PUT /configuration` — Update threshold/participants & supersede prior active share set (`requireVaultUnlock`, `requireRecentAuth`)
- `POST /share-sets/prepare`, `POST /share-sets`, `GET /share-sets`, `POST /share-sets/:shareSetId/revoke` (`requireVaultUnlock`, recent re-auth for writes)
- `GET /shares/my`, `GET /shares/my/:shareId` — Strict recipient-only active encrypted share retrieval (`requireAuth`, `requireAppUnlock`)

---

## 8. Testing Results

Verified across backend unit/integration tests, workspace lint/build checks, and live Chromium browser verification:
- **Backend Automated Suites (`npm test` -> Phases 2–5):** Invitations (`invalid`, `duplicate`, `self`, `expired`, `reuse`, `wrong email`, `unauthorized revoke`), permissions (`owner management`, `contact self-edit blocked`, `unrelated isolation`, `emergency contact denied shares`, `cross-participant share isolation`), and cryptography (`ECDH P-256` challenge & key rotation, `3-of-5` and `2-of-4` `shamir-secret-sharing` split/reconstruction, `>= t` exact match, `< t` rejection, wrong private key rejection, modified ciphertext/IV rejection, substituted vault/participant AAD rejection, revoked share-set rejection, VMK regeneration continuity, and audit logging).
- **Live Browser Verification (`http://localhost:5173` on Chromium):** Executed multi-account onboarding (`Bob`, `Carol`, `Alice`), recipient key registration + local unwrap verification, trusted contact invitations + email token acceptance, role promotion, `2-of-2` threshold saving & client-side Shamir share generation, zero-plaintext DB verification (`leaked: []`, zero plain private keys), contact removal invalidating active share sets, and desktop + mobile responsiveness checks with `0` console errors, `0` uncaught page errors, and `0` unexpected HTTP 5xx responses.

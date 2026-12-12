# Phase 4 — Digital Asset Vault

> **Scope & Boundaries:** This document specifies the Phase 4 implementation of the **Digital Estate Planner** Digital Asset Vault. It builds strictly on Phase 1 (monorepo foundation), Phase 2 (server-side session authentication), and Phase 3 (backend-enforced App Lock via WebAuthn passkeys and 6-digit Argon2id PIN). **Trusted Contacts, Shamir's Secret Sharing (`KeyShares`), Dead-Man's Switch check-ins, and Emergency Inheritance Release remain unimplemented future phases.**

---

## 1. Vault Security Architecture

The Digital Asset Vault follows a **zero-plaintext, client-side encryption** architecture separated cleanly from both Phase 2 login credentials and Phase 3 App Lock unlock tokens:

| Security Layer | Authentication / Key Material | Storage Location | Lifecycle Scope |
| :--- | :--- | :--- | :--- |
| **Phase 2: Account Session** | Argon2id Password + Email OTP -> `dep.sid` HttpOnly Cookie | MongoDB (`sessions`) | Persistent across reloads until logout / revocation / expiry |
| **Phase 3: App Lock** | WebAuthn Passkey or 6-digit Argon2id PIN -> `X-App-Unlock-Token` | JavaScript RAM (`AppLockContext` / `api.js`), SHA-256 hash in `appunlockgrants` | Locked on every refresh, reopen, 5-min inactivity, or `Lock Now` |
| **Phase 4: Digital Asset Vault** | Separate **Vault Passphrase** -> Argon2id KEK (`hash-wasm`) -> AES-256-GCM wrapped **256-bit VMK** | Unwrapped `CryptoKey` VMK in React RAM (`VaultContext`); wrapped envelope in `vaults` | Locked whenever Vault Lock, App Lock, page reload, or logout occurs |

Important separation rules enforced in code:
- **Never derive the VMK** from the account password, App Lock PIN, session ID, email address, or user ID.
- **Never transmit or persist** the plaintext Vault Passphrase or raw VMK bytes to MongoDB, backend logs, cookies, `localStorage`, `sessionStorage`, `IndexedDB`, or URLs.
- **Mandatory App Lock prerequisite:** `requireVaultUnlock` (`backend/middleware/requireAppUnlock.js`) enforces both a valid Phase 2 session (`requireAuth`) and an enabled, currently unlocked Phase 3 App Lock (`AppLockSettings.enabled === true` + valid `AppUnlockGrant`), returning `403 APP_LOCK_SETUP_REQUIRED` or `401 APP_LOCK_REQUIRED`.

---

## 2. Key-Management Architecture (VMK & Vault Passphrase)

### A. Vault Master Key (VMK)
- Generated strictly inside the browser using `crypto.getRandomValues(new Uint8Array(32))` and imported via Web Crypto `crypto.subtle.importKey("raw", ...)` as an `AES-GCM` 256-bit key (`extractable: true` strictly in memory for key wrapping and future Shamir recovery compatibility).
- The raw byte array is immediately zeroed (`rawVmkBytes.fill(0)`) after Web Crypto import.
- All asset titles, structured category payloads, encrypted filenames, and file attachments are encrypted with this single per-vault VMK.

### B. Separate Vault Passphrase & Argon2id Parameters (`hash-wasm`)
When creating or rotating the vault passphrase (`frontend/src/services/vaultKeyService.js`):
- Passphrase policy enforces 10–128 characters and is completely distinct from account login password and App Lock PIN.
- Key Derivation Function (**Argon2id** via WebAssembly `hash-wasm`):
  - `algorithm`: `"argon2id"`
  - `memoryCost`: `65536` KiB (**64 MiB** — tuned for strong GPU/ASIC resistance while remaining interactive at ~0.3–1.0s in modern desktop/mobile browsers)
  - `timeCost`: `3` iterations
  - `parallelism`: `1` lane
  - `hashLength`: `32` bytes (256-bit wrapping key)
  - `salt`: unique 16-byte (128-bit) CSPRNG `wrappingSalt` per setup and per rotation
- The derived KEK is imported into Web Crypto with `extractable: false` and key usages `["wrapKey", "unwrapKey"]` only; the intermediate WASM byte array is zeroed in a `finally` block.
- Because the backend never receives the Vault Passphrase or unwrapped VMK, **forgotten passphrases cannot be reset or recovered by the server**. Users are warned explicitly during Vault Setup and Vault Settings.

### C. Key Wrapping & Passphrase Rotation
- Wrapping uses `crypto.subtle.wrapKey("raw", vmkKey, wrappingKey, { name: "AES-GCM", iv, additionalData })` with a fresh 96-bit `wrappingIV`.
- Envelope AAD binding:
  ```text
  DEP-VAULT-WRAP-v<encryptionVersion>|<userId>|<keyVersion>
  ```
- **Passphrase Rotation (`PUT /api/vault/key-envelope`):**
  1. Validates active Phase 3 App Lock + recent Phase 2 password re-authentication (`requireRecentAuth`).
  2. Requires the user's unlocked in-memory VMK (or validates the current Vault Passphrase to unwrap the existing VMK).
  3. Generates a brand-new 16-byte `wrappingSalt` and 12-byte `wrappingIV`, increments `keyVersion`, derives a new wrapping key via Argon2id, and rewraps the **exact same VMK**.
  4. Rejects reused salt/IV (`400 FRESH_SALT_AND_IV_REQUIRED`) or stale version (`409 KEY_VERSION_CONFLICT`). All existing assets and files remain immediately decryptable without bulk re-encryption.

---

## 3. AES-256-GCM Encryption Format, IV Handling & AAD Bindings

Every sensitive datum encrypted in the browser (`frontend/src/services/vaultCryptoService.js`) uses `AES-256-GCM` with:
- **Unique 96-bit (12-byte) CSPRNG IVs** per encryption call (`crypto.getRandomValues(new Uint8Array(12))`).
- Server-side input validators (`backend/utils/vaultValidators.js`) reject any request where `titleIV === encryptionIV` or `fileNameIV === encryptionIV`.
- **128-bit GCM authentication tag verification** + deterministic context-bound **Additional Authenticated Data (AAD)** tied to server-allocated HMAC-signed IDs (`/prepare` endpoints) so ciphertexts cannot be relocated across users, assets, files, or record versions without triggering Web Crypto `OperationError`.

| Encrypted Field | IV Field | Exact UTF-8 AAD Format |
| :--- | :--- | :--- |
| `Vault.wrappedMasterKey` | `wrappingIV` | `DEP-VAULT-WRAP-v<encryptionVersion>\|<userId>\|<keyVersion>` |
| `DigitalAsset.encryptedTitle` | `titleIV` | `DEP-ASSET-TITLE-v<encryptionVersion>\|<userId>\|<assetId>\|<assetVersion>` |
| `DigitalAsset.encryptedPayload` | `encryptionIV` | `DEP-ASSET-PAYLOAD-v<encryptionVersion>\|<userId>\|<assetId>\|<assetVersion>` |
| `VaultFile.encryptedFileName` | `fileNameIV` | `DEP-FILE-NAME-v<encryptionVersion>\|<userId>\|<assetId>\|<fileId>` |
| Encrypted binary disk blob | `encryptionIV` | `DEP-FILE-DATA-v<encryptionVersion>\|<userId>\|<assetId>\|<fileId>` |

---

## 4. Asset Data Structure, Categories & Client-Side Search

### Initial 12 Asset Categories (`frontend/src/utils/vaultCategories.js`, `backend/models/DigitalAsset.js`)
1. `Personal Documents`
2. `Financial Information`
3. `Insurance`
4. `Bank and Financial Accounts`
5. `Online Accounts`
6. `Subscriptions`
7. `Cloud Storage`
8. `Social Media`
9. `Domain and Hosting`
10. `Recovery Instructions`
11. `Digital Memories`
12. `Other`

Each category renders dynamic structured continuity fields (e.g., Online Account: Service Name, Account Identifier, Recovery Website, Recovery Steps, Notes; Insurance: Provider, Policy Reference, Renewal Date, Contact Information, Notes) plus an explicit security advisory clarifying that Digital Estate Planner organizes estate directives rather than replacing primary provider authentication controls.

### Search Privacy vs. Performance Trade-off
- Only `category`, timestamps, `assetVersion`, and ciphertext fields reside in MongoDB (`DigitalAsset`). Plaintext titles and field values are never indexed on the server.
- Filtering by `category` and pagination execute server-side (`GET /api/assets?category=...&page=1&limit=20`).
- Keyword search fetches paginated ciphertext records, decrypts them strictly in browser React memory, and filters across decrypted titles, categories, and field values locally—preserving zero-plaintext confidentiality at the cost of linear client-side decryption work over fetched pages (`limit <= 50` per request; Dashboard summary loads up to 50 recent records).

---

## 5. Encrypted Document Upload & Private Storage Architecture

- **Size limit:** `10 MiB` plaintext maximum (`VAULT_MAX_FILE_SIZE_BYTES = 10485760`, plus up to 4 KiB GCM tag/multipart margin).
- **Local magic-byte verification (`inspectAndValidateLocalFile`):** Inspects raw file header bytes rather than trusting browser-provided MIME strings. Explicitly blocks executables (`MZ`, `ELF`, Mach-O, `#!`) and active web payloads (`<!doctype`, `<html`, `<svg`, `<script`), allowing verified `application/pdf`, `image/png`, `image/jpeg`, `image/webp`, UTF-8 `text/plain`, `text/csv`, `application/json`, and `DOCX`.
- **Browser encryption before transfer:** Both filename (`fileNameIV`) and full file bytes (`encryptionIV`) are encrypted using separate random IVs and server-allocated `fileId` AAD before constructing `FormData` with `"encrypted-object.bin"` (`application/octet-stream`).
- **Private Storage Adapter (`backend/services/vaultStorageService.js`):**
  - Buffered safely in RAM by `multer` (`memoryStorage()`) and persisted via `createLocalVaultStorage(baseDir)` to gitignored `backend/storage/vault/<userId>/<32hex>.enc` (`0o700` dir / `0o600` file modes).
  - Strict regex + resolved path prefix validation prevents path traversal.
  - Exposes a clean method contract (`createStorageKey`, `saveEncryptedObject`, `readEncryptedObject`, `deleteEncryptedObject`) ready for swapping to private S3/GCS bucket adapters in cloud deployments.
  - Never exposed via public static Express routes; downloads stream raw ciphertext with `Content-Type: application/octet-stream`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, and decryption metadata in headers, decrypted strictly into browser memory and cleaned up via `URL.revokeObjectURL`.

---

## 6. Workflow Diagrams

### 1. Vault Setup
```mermaid
sequenceDiagram
    actor User
    participant Browser as Browser WebCrypto and hash-wasm
    participant API as Express Vault API
    participant DB as MongoDB vaults

    User->>API: Check /api/vault/status and recent auth
    User->>Browser: Enter new Vault Passphrase (distinct from password/PIN)
    Browser->>Browser: Generate 256-bit VMK via CSPRNG
    Browser->>Browser: Generate 16-byte salt and derive 256-bit KEK via Argon2id
    Browser->>Browser: Generate 12-byte IV and wrap VMK via AES-256-GCM + Wrap AAD
    Browser->>API: POST /api/vault/setup with wrappedMasterKey, salt, IV, KDF params
    API->>DB: Insert unique Vault document for userId
    DB-->>API: Saved keyVersion 1 envelope
    API-->>Browser: 201 Created safe envelope
    Browser->>Browser: Retain unwrapped VMK in React RAM only
```

### 2. Vault Unlock
```mermaid
sequenceDiagram
    actor User
    participant Browser as Browser React RAM
    participant API as Express Vault API

    User->>Browser: Navigate to /vault (Session + App Lock already unlocked)
    Browser->>API: GET /api/vault/key-envelope (with X-App-Unlock-Token)
    API-->>Browser: Wrapped envelope (wrappedMasterKey, salt, IV, kdfParams, keyVersion)
    User->>Browser: Enter Vault Passphrase
    Browser->>Browser: Derive KEK using Argon2id and envelope salt/params
    Browser->>Browser: Unwrap VMK via AES-256-GCM verifying tag and Wrap AAD
    alt Valid Passphrase
        Browser->>Browser: Store VMK CryptoKey in RAM only and fetch encrypted assets
    else Wrong Passphrase or Tampered Envelope
        Browser-->>User: AES-GCM auth tag mismatch error (VMK remains null)
    end
```

### 3. Asset Encryption
```mermaid
sequenceDiagram
    actor User
    participant Browser as Browser VaultContext
    participant API as Express Asset API
    participant DB as MongoDB digitalassets

    User->>Browser: Fill Category Form and click Save
    Browser->>API: POST /api/assets/prepare
    API-->>Browser: Pre-allocated assetId + HMAC allocationToken + assetVersion 1
    Browser->>Browser: Encrypt title with fresh 96-bit titleIV and Title AAD
    Browser->>Browser: Encrypt fields JSON with fresh 96-bit encryptionIV and Payload AAD
    Browser->>API: POST /api/assets with ciphertexts, IVs, assetId, allocationToken
    API->>API: Verify HMAC allocationToken, distinct IVs, requireAuth, requireVaultUnlock
    API->>DB: Store zero-plaintext DigitalAsset ciphertext record
    DB-->>API: Saved asset metadata
    API-->>Browser: 201 Created encrypted asset
```

### 4. Encrypted File Upload & Download
```mermaid
sequenceDiagram
    actor User
    participant Browser as Browser File Crypto
    participant API as Express Upload Endpoint
    participant Store as Private Ciphertext Store

    User->>Browser: Select local document
    Browser->>Browser: Inspect magic bytes and check 10 MiB limit
    Browser->>API: POST /api/assets/:assetId/files/prepare
    API-->>Browser: Pre-allocated fileId + allocationToken
    Browser->>Browser: Encrypt filename and file bytes with distinct IVs and File AADs
    Browser->>API: POST /api/assets/:assetId/files multipart encrypted-object.bin
    API->>Store: Save randomized <userId>/<32hex>.enc blob
    API-->>Browser: 201 Created VaultFile safe metadata

    User->>Browser: Click Preview or Download
    Browser->>API: GET /api/assets/:assetId/files/:fileId
    API->>Store: Verify ownerId + assetId and stream ciphertext + nosniff headers
    API-->>Browser: application/octet-stream ciphertext bytes
    Browser->>Browser: Verify File AADs, decrypt bytes and filename in RAM
    Browser->>Browser: Render via revocable Blob Object URL or download
```

### 5. Vault Lock Lifecycle
```mermaid
stateDiagram-v2
    [*] --> VaultLocked: Authenticated + App Lock Unlocked
    VaultLocked --> VaultUnlocked: Unwrap VMK in RAM with Passphrase
    VaultUnlocked --> VaultLocked: Manual Lock Vault / POST api-vault-lock
    VaultUnlocked --> VaultLocked: Page Refresh or Tab Close (RAM cleared)
    VaultUnlocked --> AppLocked: 5-min Inactivity or Manual App Lock
    AppLocked --> VaultLocked: Re-unlock PIN or WebAuthn (requires fresh Passphrase)
    VaultUnlocked --> LoggedOut: Sign Out or Session Revocation
    AppLocked --> LoggedOut: Sign Out or Session Revocation
    LoggedOut --> [*]
```

---

## 7. API Endpoints Summary (Phase 4)

All endpoints below enforce `requireAuth`, `requireVaultUnlock` (`GET /api/vault/status` and `POST /api/vault/lock` use `requireAppUnlock` / `requireAuth` appropriately), origin validation, rate limiting, and double-submit `X-CSRF-Token` checks on mutations:

- `GET /api/vault/status` — Returns initialization flag, App Lock readiness, and asset counts by category.
- `POST /api/vault/setup` — Requires recent password re-auth (`requireRecentAuth`); stores initial Argon2id + AES-GCM wrapped VMK envelope (`201`).
- `GET /api/vault/key-envelope` — Returns current user's safe wrapped envelope metadata (`keyVersion`, `wrappingSalt`, `wrappingIV`, `kdfParameters`, `wrappedMasterKey`).
- `PUT /api/vault/key-envelope` — Requires `requireRecentAuth` and optimistic `expectedKeyVersion`; enforces fresh `wrappingSalt` and `wrappingIV` on passphrase rotation.
- `POST /api/vault/lock` — Acknowledges explicit Vault Lock without terminating Phase 2 login session or Phase 3 App Lock grant unless triggered together.
- `POST /api/assets/prepare` — Allocates MongoDB `assetId` signed with HMAC `allocationToken` before browser encryption.
- `POST /api/assets` — Persists client-encrypted asset ciphertext and distinct IVs.
- `GET /api/assets` — Paginated (`page`, `limit <= 50`) ciphertext listing with optional `category` filter and summary counts.
- `GET /api/assets/:assetId` — Returns single owner-isolated ciphertext asset with encrypted `fileReferences`.
- `PUT /api/assets/:assetId` — Atomically updates ciphertexts with optimistic `expectedAssetVersion` concurrency check and increments `assetVersion`.
- `DELETE /api/assets/:assetId` — Deletes owner asset, cascades `VaultFile` DB deletions, and removes `.enc` blobs from private storage.
- `POST /api/assets/:assetId/files/prepare` — Allocates signed `fileId` + byte/MIME policy constraints before browser file encryption.
- `POST /api/assets/:assetId/files` — Accepts `multipart/form-data` `encryptedFile` (`17..maxEncryptedFileBytes`), validates distinct IVs and metadata, writes randomized `.enc` file.
- `GET /api/assets/:assetId/files/:fileId` — Streams raw `application/octet-stream` ciphertext with `X-Content-Type-Options: nosniff` and `Cache-Control: no-store`.
- `DELETE /api/assets/:assetId/files/:fileId` — Removes `VaultFile` reference, MongoDB document, and physical ciphertext file.

---

## 8. Future Shamir Recovery Extension Point

Phase 4 intentionally stores a **random 256-bit VMK** wrapped in `Vault.wrappedMasterKey` rather than deriving asset encryption keys directly from the passphrase. Because the VMK is an extractable in-memory `CryptoKey`, future phases can split the raw 256-bit VMK using **Shamir's Secret Sharing** (`t`-of-`n` threshold shares distributed to `TrustedContacts`) and reconstruct that exact VMK upon verified quorum approval—without modifying `Vault.wrappedMasterKey` for the owner or re-encrypting any stored `DigitalAsset` or `VaultFile` ciphertexts.

---

## 9. Environment Variables

Added in `backend/.env.example`:
- `VAULT_STORAGE_DIR=./storage/vault` — Directory root for private encrypted file blobs (relative to `backend/` unless absolute; gitignored under `backend/storage/`).
- `VAULT_MAX_FILE_SIZE_BYTES=10485760` — Maximum plaintext upload byte cap before encryption (`10 MiB`).

---

## 10. Known Limitations & Browser Threat Model

- **Endpoint & Browser Compromise:** Client-side Web Crypto relies on trusted delivery of frontend assets over HTTPS and an uncompromised browser runtime. A malicious browser extension, compromised device OS, or XSS injection while unlocked could inspect JavaScript RAM (`vmkKey` or decrypted React state).
- **JavaScript Heap Garbage Collection:** Clearing React references (`setVmkKey(null)`) prevents application-level access immediately, though low-level JavaScript engines do not provide deterministic memory zeroing for every historical immutable string or typed array copy prior to GC.
- **No Recovery for Lost Vault Passphrase (Phase 4):** Because Shamir's Secret Sharing and Trusted Contacts belong to future phases, losing the separate Vault Passphrase permanently prevents unwrapping the VMK.

---

## 11. Testing Results Summary

Verified across automated integration tests, workspace static checks, dev-server startup checks, and real Chromium browser E2E testing:

- **Backend Integration Suite (`npm test` -> `tests/phase2.test.js`, `tests/phase3.test.js`, `tests/phase4.test.js`):**
  - Phase 2 Authentication & Account Security Suite: 8/8 passing (registration, email verification, OTP device verification, sessions, trusted devices, reset, rate limits).
  - Phase 3 App Lock & Biometric WebAuthn Suite: 5/5 passing (initial settings, WebAuthn FIDO2 virtual authenticator, 6-digit PIN + progressive cooldowns, unlock grants, revocation integration).
  - Phase 4 Digital Asset Vault Suite: 3/3 test suites passing (App Lock `403 APP_LOCK_SETUP_REQUIRED` & `401 APP_LOCK_REQUIRED`, recent auth `403 RECENT_AUTH_REQUIRED`, Argon2id + AES-GCM key wrapping, tampered ciphertext/IV/AAD rejection, CRUD + pagination + category filter + client decrypted search, zero plaintext in MongoDB `DigitalAsset`/`Vault`/`VaultFile`, strict cross-user owner isolation, encrypted PDF/TXT upload & download + disk ciphertext verification + `413` oversized & disallowed MIME rejection, cascading delete cleanup, and passphrase rotation preserving VMK decryptability).
- **Live Browser E2E Verification (`http://localhost:5173` on Chromium):**
  - Verified full onboarding -> App Lock PIN setup -> blocked Vault prerequisite gate before App Lock -> initial Vault Setup (password confirm + separate Vault Passphrase) -> Insurance asset creation -> browser-side search & category filter -> encrypted `estate-checklist.txt` upload, decrypted in-memory preview, and attachment deletion -> asset edit (`v2`) -> Vault Passphrase rotation (`v2`) -> manual Vault Lock rejecting old passphrase & unlocking with rotated passphrase -> page reload relocking App Lock and purging RAM VMK -> responsive desktop & mobile layouts with **0 console errors** and **0 uncaught page errors**.
  - Verified zero plaintext leakage in MongoDB collections via local DB inspector (`vaultCount: 1`, `assetCount: 1`, `fileCount: 1`, `leaked: []`) and verified zero `localStorage` / `sessionStorage` / `indexedDB` calls in `frontend/src`.
- **Workspace Lint, Production Build & Dev Startup:**
  - Verified `npm run lint` (`eslint .` on frontend and backend) with 0 errors and 0 warnings.
  - Verified `npm run build` (`vite build`) cleanly compiles the production bundle.
  - Verified root `npm run dev` boots backend + frontend with MongoDB (`digital_estate_planner`) returning `GET /api/health` `200`, `GET /api/health/database` `200` (`"connected"`), and Vite `200`.

import {
  base64ToBytes,
  bytesToBase64,
  generateAssetDek,
  unwrapAssetDekForOwner,
  wrapAssetDekForOwner,
} from "./vaultKeyService";

export const VAULT_MAX_PLAINTEXT_FILE_BYTES = 10 * 1024 * 1024; // 10 MiB

const SAFE_TEXT_EXTENSIONS = new Set(["txt", "csv", "json"]);
const ALLOWED_SAFE_MIMES = new Set([
  "application/pdf",
  "image/png",
  "image/jpeg",
  "image/webp",
  "text/plain",
  "text/csv",
  "application/json",
  "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
]);

function encodeUtf8(value) {
  return new TextEncoder().encode(String(value));
}

function decodeUtf8(buffer) {
  return new TextDecoder("utf-8", { fatal: true }).decode(buffer);
}

export function buildAssetTitleAad({
  userId,
  assetId,
  assetVersion = 1,
  encryptionVersion = 1,
}) {
  return encodeUtf8(
    `DEP-ASSET-TITLE-v${encryptionVersion}|${String(userId)}|${String(assetId)}|${Number(assetVersion)}`
  );
}

export function buildAssetPayloadAad({
  userId,
  assetId,
  assetVersion = 1,
  encryptionVersion = 1,
}) {
  return encodeUtf8(
    `DEP-ASSET-PAYLOAD-v${encryptionVersion}|${String(userId)}|${String(assetId)}|${Number(assetVersion)}`
  );
}

export function buildFileNameAad({
  userId,
  assetId,
  fileId,
  encryptionVersion = 1,
}) {
  return encodeUtf8(
    `DEP-FILE-NAME-v${encryptionVersion}|${String(userId)}|${String(assetId)}|${String(fileId)}`
  );
}

export function buildFileDataAad({
  userId,
  assetId,
  fileId,
  encryptionVersion = 1,
}) {
  return encodeUtf8(
    `DEP-FILE-DATA-v${encryptionVersion}|${String(userId)}|${String(assetId)}|${String(fileId)}`
  );
}

/**
 * Encrypts a UTF-8 string using AES-256-GCM with a unique CSPRNG 96-bit IV and AAD.
 */
export async function encryptTextWithVmk({ vmkKey, plaintext, aad }) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertextBuffer = await crypto.subtle.encrypt(
    {
      name: "AES-GCM",
      iv,
      additionalData: aad,
    },
    vmkKey,
    encodeUtf8(plaintext)
  );

  return {
    ciphertextB64: bytesToBase64(new Uint8Array(ciphertextBuffer)),
    ivB64: bytesToBase64(iv),
  };
}

/**
 * Decrypts AES-256-GCM Base64 ciphertext validating GCM auth tag and AAD context.
 */
export async function decryptTextWithVmk({ vmkKey, ciphertextB64, ivB64, aad }) {
  const ciphertextBytes = base64ToBytes(ciphertextB64);
  const ivBytes = base64ToBytes(ivB64);

  const plainBuffer = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv: ivBytes,
      additionalData: aad,
    },
    vmkKey,
    ciphertextBytes
  );

  return decodeUtf8(plainBuffer);
}

/**
 * Encrypts an asset title and category-specific payload JSON using independent
 * 96-bit IVs and strict server-provided AAD context bindings.
 */
export async function encryptAssetRecord({
  vmkKey,
  title,
  category,
  fields,
  userId,
  assetId,
  assetVersion = 1,
  encryptionVersion = 1,
}) {
  const cleanTitle = String(title || "").trim();
  const payloadJson = JSON.stringify({
    category,
    fields: fields || {},
    updatedClientAt: new Date().toISOString(),
  });

  const [titleCipher, payloadCipher] = await Promise.all([
    encryptTextWithVmk({
      vmkKey,
      plaintext: cleanTitle,
      aad: buildAssetTitleAad({
        userId,
        assetId,
        assetVersion,
        encryptionVersion,
      }),
    }),
    encryptTextWithVmk({
      vmkKey,
      plaintext: payloadJson,
      aad: buildAssetPayloadAad({
        userId,
        assetId,
        assetVersion,
        encryptionVersion,
      }),
    }),
  ]);

  return {
    category,
    encryptedTitle: titleCipher.ciphertextB64,
    titleIV: titleCipher.ivB64,
    encryptedPayload: payloadCipher.ciphertextB64,
    encryptionIV: payloadCipher.ivB64,
    encryptionVersion,
  };
}

/**
 * Encrypts a v2 DigitalAsset record using a fresh per-asset random 256-bit DEK,
 * wrapping that DEK under the owner's VMK (never storing plaintext DEKs).
 */
export async function encryptAssetRecordV2({
  vmkKey,
  existingDekKey = null,
  title,
  category,
  fields,
  userId,
  assetId,
  assetVersion = 1,
  dekVersion = 1,
  ownerDekVaultKeyVersion = 1,
}) {
  const dekKey = existingDekKey || (await generateAssetDek());
  const cleanTitle = String(title || "").trim();
  const payloadJson = JSON.stringify({
    category,
    fields: fields || {},
    updatedClientAt: new Date().toISOString(),
  });

  const [titleCipher, payloadCipher, dekEnvelope] = await Promise.all([
    encryptTextWithVmk({
      vmkKey: dekKey,
      plaintext: cleanTitle,
      aad: buildAssetTitleAad({
        userId,
        assetId,
        assetVersion,
        encryptionVersion: 2,
      }),
    }),
    encryptTextWithVmk({
      vmkKey: dekKey,
      plaintext: payloadJson,
      aad: buildAssetPayloadAad({
        userId,
        assetId,
        assetVersion,
        encryptionVersion: 2,
      }),
    }),
    existingDekKey
      ? Promise.resolve(null)
      : wrapAssetDekForOwner({
          dekKey,
          vmkKey,
          userId,
          assetId,
          dekVersion,
          ownerDekVaultKeyVersion,
        }),
  ]);

  return {
    dekKey,
    payload: {
      category,
      encryptedTitle: titleCipher.ciphertextB64,
      titleIV: titleCipher.ivB64,
      encryptedPayload: payloadCipher.ciphertextB64,
      encryptionIV: payloadCipher.ivB64,
      keyFormatVersion: 2,
      encryptionVersion: 2,
      ...(dekEnvelope || {}),
    },
  };
}

/**
 * Dual-version decryption supporting both legacy v1 (direct VMK) and v2
 * (per-asset DEK via ownerWrappedDek or emergency ReleaseKEK grant DEK).
 */
export async function decryptAssetRecord({
  vmkKey = null,
  dekKey = null,
  asset,
  userId,
}) {
  const ownerId = asset.userId || userId;
  const keyFormatVersion = asset.keyFormatVersion || 1;
  const assetVersion = asset.assetVersion || 1;
  const encryptionVersion =
    asset.encryptionVersion || (keyFormatVersion === 2 ? 2 : 1);

  try {
    let decryptionKey = dekKey;
    if (!decryptionKey) {
      if (!vmkKey) {
        throw new Error("Missing decryption key for asset.");
      }
      if (keyFormatVersion === 2) {
        if (!asset.ownerWrappedDek || !asset.ownerDekIv) {
          throw new Error("Missing owner DEK envelope for v2 asset.");
        }
        decryptionKey = await unwrapAssetDekForOwner({
          asset,
          vmkKey,
          userId: ownerId,
          extractable: false,
        });
      } else {
        decryptionKey = vmkKey;
      }
    }

    const [decryptedTitle, decryptedPayloadRaw] = await Promise.all([
      decryptTextWithVmk({
        vmkKey: decryptionKey,
        ciphertextB64: asset.encryptedTitle,
        ivB64: asset.titleIV,
        aad: buildAssetTitleAad({
          userId: ownerId,
          assetId: asset.id,
          assetVersion,
          encryptionVersion,
        }),
      }),
      decryptTextWithVmk({
        vmkKey: decryptionKey,
        ciphertextB64: asset.encryptedPayload,
        ivB64: asset.encryptionIV,
        aad: buildAssetPayloadAad({
          userId: ownerId,
          assetId: asset.id,
          assetVersion,
          encryptionVersion,
        }),
      }),
    ]);

    const parsedPayload = JSON.parse(decryptedPayloadRaw);
    const decryptedFiles = Array.isArray(asset.fileReferences)
      ? await Promise.all(
          asset.fileReferences.map(async (fileRef) => {
            if (!fileRef?.encryptedFileName || !fileRef?.fileNameIV) {
              return fileRef;
            }
            const fileEncVer =
              fileRef.encryptionVersion || (keyFormatVersion === 2 ? 2 : 1);
            try {
              const name = await decryptTextWithVmk({
                vmkKey: decryptionKey,
                ciphertextB64: fileRef.encryptedFileName,
                ivB64: fileRef.fileNameIV,
                aad: buildFileNameAad({
                  userId: ownerId,
                  assetId: asset.id,
                  fileId: fileRef.id,
                  encryptionVersion: fileEncVer,
                }),
              });
              return { ...fileRef, decryptedName: name, nameDecryptedOk: true };
            } catch {
              return {
                ...fileRef,
                decryptedName: "Encrypted Attachment (verification failed)",
                nameDecryptedOk: false,
              };
            }
          })
        )
      : [];

    return {
      ...asset,
      decryptedOk: true,
      decryptedTitle,
      decryptedFields: parsedPayload?.fields || {},
      decryptedUpdatedAt: parsedPayload?.updatedClientAt || asset.updatedAt,
      decryptedFiles,
    };
  } catch {
    return {
      ...asset,
      decryptedOk: false,
      decryptedTitle: "Unable to decrypt asset (key or integrity mismatch)",
      decryptedFields: {},
      decryptedFiles: [],
    };
  }
}

function bytesMatchPrefix(bytes, signature) {
  if (bytes.length < signature.length) return false;
  return signature.every((byte, idx) => bytes[idx] === byte);
}

/**
 * Inspects file magic-byte signatures and size bounds locally before encryption,
 * refusing executable binaries, scripts, HTML/SVG vectors, and oversized files
 * without trusting browser-reported file.type strings.
 */
export async function inspectAndValidateLocalFile(
  file,
  maxBytes = VAULT_MAX_PLAINTEXT_FILE_BYTES,
  allowedMimeTypes = ALLOWED_SAFE_MIMES
) {
  const allowedSet =
    allowedMimeTypes instanceof Set
      ? allowedMimeTypes
      : new Set(allowedMimeTypes);

  if (!file || typeof file.arrayBuffer !== "function") {
    throw new Error("Please select a valid document file.");
  }
  if (file.size <= 0) {
    throw new Error("Empty files cannot be encrypted and stored.");
  }
  if (file.size > maxBytes) {
    const maxMb = Math.round(maxBytes / (1024 * 1024));
    throw new Error(`File exceeds maximum size of ${maxMb} MB.`);
  }

  const sanitizedName = String(file.name || "document.bin")
    .split(/[/\\]/)
    .pop()
    .trim()
    .slice(0, 180) || "document.bin";

  const ext = sanitizedName.includes(".")
    ? sanitizedName.split(".").pop().toLowerCase()
    : "";

  const headerBytes = new Uint8Array(await file.slice(0, 64).arrayBuffer());

  // Reject executable signatures (PE/MZ, ELF, Mach-O) and shell scripts unconditionally
  if (
    bytesMatchPrefix(headerBytes, [0x4d, 0x5a]) || // MZ (.exe/.dll)
    bytesMatchPrefix(headerBytes, [0x7f, 0x45, 0x4c, 0x46]) || // ELF
    bytesMatchPrefix(headerBytes, [0xfe, 0xed, 0xfa, 0xce]) ||
    bytesMatchPrefix(headerBytes, [0xcf, 0xfa, 0xed, 0xfe]) ||
    bytesMatchPrefix(headerBytes, [0x23, 0x21]) // #!
  ) {
    throw new Error("Executable or script files are blocked from vault upload.");
  }

  let verifiedMime = null;

  if (bytesMatchPrefix(headerBytes, [0x25, 0x50, 0x44, 0x46, 0x2d])) {
    verifiedMime = "application/pdf";
  } else if (
    bytesMatchPrefix(headerBytes, [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])
  ) {
    verifiedMime = "image/png";
  } else if (bytesMatchPrefix(headerBytes, [0xff, 0xd8, 0xff])) {
    verifiedMime = "image/jpeg";
  } else if (
    bytesMatchPrefix(headerBytes, [0x52, 0x49, 0x46, 0x46]) &&
    headerBytes.length >= 12 &&
    String.fromCharCode(
      headerBytes[8],
      headerBytes[9],
      headerBytes[10],
      headerBytes[11]
    ) === "WEBP"
  ) {
    verifiedMime = "image/webp";
  } else if (
    bytesMatchPrefix(headerBytes, [0x50, 0x4b, 0x03, 0x04]) &&
    ext === "docx"
  ) {
    verifiedMime =
      "application/vnd.openxmlformats-officedocument.wordprocessingml.document";
  } else if (SAFE_TEXT_EXTENSIONS.has(ext)) {
    const fullBuffer = new Uint8Array(await file.arrayBuffer());
    if (fullBuffer.includes(0)) {
      throw new Error("Binary data is not permitted in text document files.");
    }
    let decoded;
    try {
      decoded = decodeUtf8(fullBuffer);
    } catch {
      throw new Error("Text file must use valid UTF-8 encoding.");
    }
    const trimmed = decoded.trimStart().toLowerCase();
    if (
      trimmed.startsWith("<!doctype") ||
      trimmed.startsWith("<html") ||
      trimmed.startsWith("<svg") ||
      trimmed.startsWith("<script")
    ) {
      throw new Error(
        "Active HTML or SVG documents are not permitted in the vault."
      );
    }
    if (ext === "json") {
      try {
        JSON.parse(decoded);
      } catch {
        throw new Error("JSON document is malformed.");
      }
      verifiedMime = "application/json";
    } else if (ext === "csv") {
      verifiedMime = "text/csv";
    } else {
      verifiedMime = "text/plain";
    }
  }

  if (!verifiedMime || !allowedSet.has(verifiedMime)) {
    throw new Error(
      "Unsupported file signature. Upload PDF, PNG, JPEG, WEBP, DOCX, TXT, CSV, or JSON documents."
    );
  }

  return {
    verifiedMimeType: verifiedMime,
    sanitizedName,
    size: file.size,
  };
}

/**
 * Encrypts file name + file bytes with distinct 96-bit IVs and AAD bindings before upload.
 */
export async function encryptFileForUpload({
  vmkKey,
  file,
  sanitizedName,
  verifiedMimeType,
  userId,
  assetId,
  fileId,
  encryptionVersion = 1,
}) {
  const [nameCipher, rawBuffer] = await Promise.all([
    encryptTextWithVmk({
      vmkKey,
      plaintext: sanitizedName,
      aad: buildFileNameAad({ userId, assetId, fileId, encryptionVersion }),
    }),
    file.arrayBuffer(),
  ]);

  const fileIv = crypto.getRandomValues(new Uint8Array(12));
  const encryptedBytesBuffer = await crypto.subtle.encrypt(
    {
      name: "AES-GCM",
      iv: fileIv,
      additionalData: buildFileDataAad({
        userId,
        assetId,
        fileId,
        encryptionVersion,
      }),
    },
    vmkKey,
    rawBuffer
  );

  const encryptedBlob = new Blob([new Uint8Array(encryptedBytesBuffer)], {
    type: "application/octet-stream",
  });

  return {
    encryptedBlob,
    encryptedFileName: nameCipher.ciphertextB64,
    fileNameIV: nameCipher.ivB64,
    encryptionIV: bytesToBase64(fileIv),
    mimeType: verifiedMimeType,
    encryptionVersion,
  };
}

/**
 * Decrypts downloaded file ciphertext in memory supporting both v1 (VMK) and v2 (assetDEK).
 */
export async function decryptDownloadedFile({
  vmkKey = null,
  dekKey = null,
  asset = null,
  encryptedArrayBuffer,
  fileMeta,
  userId,
  assetId,
}) {
  const ownerId = fileMeta.userId || asset?.userId || userId;
  const encryptionVersion =
    fileMeta.encryptionVersion ||
    ((fileMeta.keyFormatVersion || asset?.keyFormatVersion || 1) === 2 ? 2 : 1);
  const ivBytes = base64ToBytes(fileMeta.encryptionIV);

  let decryptionKey = dekKey;
  if (!decryptionKey) {
    if (!vmkKey) {
      throw new Error("Missing decryption key for attachment.");
    }
    if ((fileMeta.keyFormatVersion || asset?.keyFormatVersion || 1) === 2) {
      if (!asset?.ownerWrappedDek || !asset?.ownerDekIv) {
        throw new Error("Missing owner DEK envelope for v2 attachment.");
      }
      decryptionKey = await unwrapAssetDekForOwner({
        asset,
        vmkKey,
        userId: ownerId,
        extractable: false,
      });
    } else {
      decryptionKey = vmkKey;
    }
  }

  const [plainFileBuffer, plainFileName] = await Promise.all([
    crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: ivBytes,
        additionalData: buildFileDataAad({
          userId: ownerId,
          assetId,
          fileId: fileMeta.id,
          encryptionVersion,
        }),
      },
      decryptionKey,
      encryptedArrayBuffer
    ),
    decryptTextWithVmk({
      vmkKey: decryptionKey,
      ciphertextB64: fileMeta.encryptedFileName,
      ivB64: fileMeta.fileNameIV,
      aad: buildFileNameAad({
        userId: ownerId,
        assetId,
        fileId: fileMeta.id,
        encryptionVersion,
      }),
    }),
  ]);

  const safeMime = ALLOWED_SAFE_MIMES.has(fileMeta.mimeType)
    ? fileMeta.mimeType
    : "application/octet-stream";

  return {
    decryptedBlob: new Blob([plainFileBuffer], { type: safeMime }),
    decryptedFileName: plainFileName,
    mimeType: safeMime,
  };
}

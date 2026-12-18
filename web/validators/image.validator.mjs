/**
 * ScamShield AI - Image and Screenshot Validator
 * Modules 1 (Receipts), 4 (Screenshots), 5 (QR Images)
 */

export const MAX_IMAGE_SIZE_BYTES = 5_000_000; // 5 MB

export const SUPPORTED_MIME_TYPES = new Set([
  'image/png',
  'image/jpeg',
  'image/webp'
]);

/**
 * Validates raw image bytes against magic signatures.
 * @param {Buffer|Uint8Array} bytes
 * @param {string} [expectedMime]
 * @returns {{ valid: boolean, mime?: string, error?: string }}
 */
export function validateImageSignature(bytes, expectedMime) {
  if (!bytes || !(bytes instanceof Uint8Array || Buffer.isBuffer(bytes))) {
    return { valid: false, error: 'Invalid image buffer.' };
  }

  if (bytes.length < 12) {
    return { valid: false, error: 'Image file is too small or corrupted.' };
  }

  if (bytes.length > MAX_IMAGE_SIZE_BYTES) {
    const sizeMb = (bytes.length / (1024 * 1024)).toFixed(1);
    return { valid: false, error: `Image size (${sizeMb} MB) exceeds maximum limit of 5 MB.` };
  }

  // Check common rejected formats:
  // PDF magic: %PDF (0x25 0x50 0x44 0x46)
  if (bytes[0] === 0x25 && bytes[1] === 0x50 && bytes[2] === 0x44 && bytes[3] === 0x46) {
    return { valid: false, error: 'PDF documents are not supported. Please upload a PNG, JPEG or WebP screenshot or image.' };
  }

  // ZIP / DOCX magic: PK\x03\x04 (0x50 0x4B 0x03 0x04)
  if (bytes[0] === 0x50 && bytes[1] === 0x4B && bytes[2] === 0x03 && bytes[3] === 0x04) {
    return { valid: false, error: 'Document archives (DOCX/ZIP) are not supported. Upload a PNG, JPEG or WebP image.' };
  }

  // Check PNG: 89 50 4E 47 0D 0A 1A 0A
  const isPng = bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4E && bytes[3] === 0x47 &&
                bytes[4] === 0x0D && bytes[5] === 0x0A && bytes[6] === 0x1A && bytes[7] === 0x0A;
  if (isPng) {
    return { valid: true, mime: 'image/png' };
  }

  // Check JPEG: FF D8 FF
  const isJpeg = bytes[0] === 0xFF && bytes[1] === 0xD8 && bytes[2] === 0xFF;
  if (isJpeg) {
    return { valid: true, mime: 'image/jpeg' };
  }

  // Check WebP: RIFF at 0..3 and WEBP at 8..11
  const isWebp = bytes[0] === 0x52 && bytes[1] === 0x49 && bytes[2] === 0x46 && bytes[3] === 0x46 &&
                 bytes[8] === 0x57 && bytes[9] === 0x45 && bytes[10] === 0x42 && bytes[11] === 0x50;
  if (isWebp) {
    return { valid: true, mime: 'image/webp' };
  }

  return { valid: false, error: 'Unsupported or corrupted image file. Please upload a valid PNG, JPEG, or WebP image.' };
}

/**
 * Validates a base64 Data URI string.
 * @param {string} dataUri
 * @returns {{ valid: boolean, error?: string, mime?: string, buffer?: Buffer, sizeBytes?: number }}
 */
export function validateImageBase64(dataUri) {
  if (!dataUri || typeof dataUri !== 'string') {
    return { valid: false, error: 'Upload an image file.' };
  }

  if (!dataUri.startsWith('data:image/')) {
    return { valid: false, error: 'Invalid image format. Expected image data URI.' };
  }

  const matches = dataUri.match(/^data:(image\/(png|jpeg|webp));base64,([A-Za-z0-9+/=]+)$/);
  if (!matches) {
    return { valid: false, error: 'Use a PNG, JPEG or WebP image file.' };
  }

  const declaredMime = matches[1];
  const base64Data = matches[3];

  let buffer;
  try {
    buffer = Buffer.from(base64Data, 'base64');
  } catch {
    return { valid: false, error: 'Corrupted image base64 data.' };
  }

  const sigCheck = validateImageSignature(buffer, declaredMime);
  if (!sigCheck.valid) {
    return { valid: false, error: sigCheck.error };
  }

  return {
    valid: true,
    mime: sigCheck.mime,
    buffer,
    sizeBytes: buffer.length
  };
}

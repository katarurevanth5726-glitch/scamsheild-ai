import jsQR from 'jsqr';

export interface DecodedQRResult {
  rawText: string;
  isUpi: boolean;
  upiParams?: {
    pa?: string; // Payee Address (VPA)
    pn?: string; // Payee Name
    am?: string; // Amount
    cu?: string; // Currency
    mc?: string; // Merchant Code
    tr?: string; // Transaction Reference ID
    tn?: string; // Transaction Note
    url?: string; // Reference URL
  };
  isUrl: boolean;
  urlProtocol?: string;
  urlHostname?: string;
  upiFormatCheckNote?: string;
  error?: string;
}

/**
 * Decodes a QR code from an HTML Image, Canvas, or base64 image data URL.
 * Strictly extracts the data string WITHOUT opening any links or triggering any payment intents.
 */
export async function decodeQrFromImage(imageSrc: string): Promise<DecodedQRResult | null> {
  return new Promise((resolve) => {
    const img = new Image();
    img.crossOrigin = 'Anonymous';
    img.onload = () => {
      const canvas = document.createElement('canvas');
      const ctx = canvas.getContext('2d');
      if (!ctx) {
        resolve(null);
        return;
      }

      canvas.width = img.width;
      canvas.height = img.height;
      ctx.drawImage(img, 0, 0, img.width, img.height);

      const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);
      const code = jsQR(imageData.data, imageData.width, imageData.height, {
        inversionAttempts: 'attemptBoth',
      });

      if (!code || !code.data) {
        resolve(null);
        return;
      }

      const result = parseDecodedPayload(code.data);
      resolve(result);
    };

    img.onerror = () => {
      resolve(null);
    };

    img.src = imageSrc;
  });
}

/**
 * Decodes a QR code from raw canvas video frame / ImageData.
 */
export function decodeQrFromImageData(imageData: ImageData): DecodedQRResult | null {
  try {
    const code = jsQR(imageData.data, imageData.width, imageData.height, {
      inversionAttempts: 'dontInvert',
    });

    if (!code || !code.data) return null;
    return parseDecodedPayload(code.data);
  } catch (e) {
    console.error('QR decode frame error:', e);
    return null;
  }
}

/**
 * Parse extracted QR text string for UPI or URL metadata without performing any active network actions.
 */
export function parseDecodedPayload(raw: string): DecodedQRResult {
  const trimmed = raw.trim();
  const isUpi = trimmed.toLowerCase().startsWith('upi://pay');
  const isHttpUrl = /^https?:\/\//i.test(trimmed);

  const result: DecodedQRResult = {
    rawText: trimmed,
    isUpi,
    isUrl: isHttpUrl,
  };

  if (isUpi) {
    try {
      // Parse UPI URI parameters (e.g. upi://pay?pa=name@bank&pn=Merchant&am=100&cu=INR)
      const urlObj = new URL(trimmed);
      const params = urlObj.searchParams;
      result.upiParams = {
        pa: params.get('pa') || undefined,
        pn: params.get('pn') || undefined,
        am: params.get('am') || undefined,
        cu: params.get('cu') || undefined,
        mc: params.get('mc') || undefined,
        tr: params.get('tr') || undefined,
        tn: params.get('tn') || undefined,
        url: params.get('url') || undefined,
      };
      result.upiFormatCheckNote =
        'Format Check: Syntax follows standard UPI URI structure. Note: Valid formatting does NOT verify the legitimacy, identity, or safety of the receiver.';
    } catch {
      // Fallback manual regex parser if URL parsing fails on custom upi:// protocol
      const queryPart = trimmed.split('?')[1] || '';
      const params = new URLSearchParams(queryPart);
      result.upiParams = {
        pa: params.get('pa') || undefined,
        pn: params.get('pn') || undefined,
        am: params.get('am') || undefined,
        cu: params.get('cu') || undefined,
        mc: params.get('mc') || undefined,
        tr: params.get('tr') || undefined,
        tn: params.get('tn') || undefined,
        url: params.get('url') || undefined,
      };
      result.upiFormatCheckNote =
        'Format Check: Syntax follows standard UPI URI structure. Note: Valid formatting does NOT verify the legitimacy, identity, or safety of the receiver.';
    }
  } else if (isHttpUrl) {
    try {
      const urlObj = new URL(trimmed);
      result.urlProtocol = urlObj.protocol.replace(':', '');
      result.urlHostname = urlObj.hostname;
    } catch {
      // Invalid URL format
    }
  }

  return result;
}

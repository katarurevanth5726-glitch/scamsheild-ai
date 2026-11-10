/**
 * ScamShield AI - Threat Feed Fetcher & Incremental Synchronization
 * 
 * Safely retrieves official external threat feeds with:
 * 1. ETag (If-None-Match) & Last-Modified (If-Modified-Since) incremental HTTP caching.
 * 2. HTTP 304 Not Modified detection to avoid redundant download and parse cycles.
 * 3. Enforced timeout deadlines (AbortSignal.timeout) and response size limits (max 50MB).
 * 4. Content-Type and HTTP status validation.
 * 5. Categorized failure handling (429 Rate Limit, 401/403 Auth, 404 Missing, 5xx Server Error).
 * 6. Exponential backoff with jitter for transient provider failures.
 * 7. Safeguard 8: NEVER visits, resolves, or crawls untrusted target domains.
 */

export const DEFAULT_FETCH_TIMEOUT_MS = 30 * 1000; // 30s
export const DEFAULT_MAX_SIZE_BYTES = 50 * 1024 * 1024; // 50MB

export class FetchError extends Error {
  constructor(message, options = {}) {
    super(message);
    this.name = 'FetchError';
    this.status = options.status || 0;
    this.code = options.code || 'FETCH_ERROR';
    this.retryable = options.retryable ?? false;
    this.retryAfter = options.retryAfter || null;
  }
}

/**
 * Sanitizes an endpoint URL to prevent credentials or tokens from leaking in error messages.
 * @param {string} urlStr
 * @returns {string}
 */
export function sanitizeEndpointUrl(urlStr) {
  if (!urlStr || typeof urlStr !== 'string') return '';
  return urlStr
    .replace(/(api[-_]?key|token|auth)=([^&]+)/gi, '$1=[REDACTED]')
    .replace(/:\/\/[^:]+:[^@]+@/, '://[REDACTED]@');
}

/**
 * Fetches an official feed endpoint with support for ETag/Last-Modified conditional headers.
 * 
 * @param {string} endpointUrl
 * @param {Object} [options]
 * @param {string} [options.etag] - Stored ETag from previous synchronization
 * @param {string} [options.lastModified] - Stored Last-Modified from previous synchronization
 * @param {number} [options.timeoutMs=30000] - Timeout in milliseconds
 * @param {number} [options.maxSizeBytes=52428800] - Maximum response size
 * @param {string|RegExp} [options.expectedContentType] - Expected MIME type
 * @param {string} [options.apiKey] - API key if required
 * @param {string} [options.authHeader='Authorization'] - Auth header name
 * @param {Function} [options.customFetch] - Optional custom fetch mock for unit tests
 * @returns {Promise<{
 *   notModified: boolean,
 *   status: number,
 *   data: string | null,
 *   etag: string | null,
 *   lastModified: string | null,
 *   contentType: string | null,
 *   downloadSize: number,
 *   durationMs: number
 * }>}
 */
export async function fetchFeedWithCache(endpointUrl, options = {}) {
  const url = String(endpointUrl || '').trim();
  if (!url) {
    throw new FetchError('Endpoint URL is required.', { code: 'INVALID_URL', retryable: false });
  }

  const timeoutMs = Number(options.timeoutMs) || DEFAULT_FETCH_TIMEOUT_MS;
  const maxSizeBytes = Number(options.maxSizeBytes) || DEFAULT_MAX_SIZE_BYTES;
  const fetchFn = options.customFetch || globalThis.fetch;

  const headers = {
    'User-Agent': 'ScamShield-Threat-Sync/1.0 (+https://scamshield.ai)',
    'Accept': 'application/json, text/csv, text/plain, */*'
  };

  if (options.etag) {
    headers['If-None-Match'] = options.etag;
  }
  if (options.lastModified) {
    headers['If-Modified-Since'] = options.lastModified;
  }
  if (options.apiKey) {
    const headerName = options.authHeader || 'Authorization';
    headers[headerName] = headerName.toLowerCase() === 'authorization' && !options.apiKey.startsWith('Bearer ')
      ? `Bearer ${options.apiKey}`
      : options.apiKey;
  }

  const startTime = Date.now();
  let response;

  try {
    response = await fetchFn(url, {
      method: 'GET',
      headers,
      signal: AbortSignal.timeout(timeoutMs)
    });
  } catch (err) {
    const durationMs = Date.now() - startTime;
    const isTimeout = err.name === 'TimeoutError' || err.name === 'AbortError';
    const cleanUrl = sanitizeEndpointUrl(url);

    throw new FetchError(
      isTimeout
        ? `Provider request timed out after ${timeoutMs}ms: ${cleanUrl}`
        : `Network connection failed: ${err.message}`,
      {
        status: isTimeout ? 504 : 0,
        code: isTimeout ? 'TIMEOUT' : 'NETWORK_ERROR',
        retryable: true
      }
    );
  }

  const durationMs = Date.now() - startTime;

  // 1. Handle HTTP 304 Not Modified (Incremental synchronization hit)
  if (response.status === 304) {
    return {
      notModified: true,
      status: 304,
      data: null,
      etag: options.etag || null,
      lastModified: options.lastModified || null,
      contentType: response.headers.get('content-type') || null,
      downloadSize: 0,
      durationMs
    };
  }

  // 2. Handle HTTP Status codes
  const status = response.status;
  const cleanUrl = sanitizeEndpointUrl(url);

  if (status === 429) {
    const retryAfter = response.headers.get('retry-after') || null;
    throw new FetchError(`Rate limit exceeded (HTTP 429) for ${cleanUrl}`, {
      status,
      code: 'RATE_LIMITED',
      retryable: true,
      retryAfter
    });
  }

  if (status === 401 || status === 403) {
    throw new FetchError(`Authentication failure (HTTP ${status}) for ${cleanUrl}. Check API key and licensing configuration.`, {
      status,
      code: 'AUTH_FAILED',
      retryable: false // Never repeatedly hammer invalid credentials
    });
  }

  if (status === 404) {
    throw new FetchError(`Feed endpoint not found (HTTP 404): ${cleanUrl}`, {
      status,
      code: 'NOT_FOUND',
      retryable: false
    });
  }

  if (status >= 500) {
    throw new FetchError(`Provider upstream server error (HTTP ${status}) for ${cleanUrl}`, {
      status,
      code: 'SERVER_ERROR',
      retryable: true
    });
  }

  if (!response.ok) {
    throw new FetchError(`Provider returned unexpected HTTP ${status} for ${cleanUrl}`, {
      status,
      code: `HTTP_${status}`,
      retryable: false
    });
  }

  // 3. Validate Content-Type if specified
  const contentType = response.headers.get('content-type') || '';
  if (options.expectedContentType) {
    const isMatch = options.expectedContentType instanceof RegExp
      ? options.expectedContentType.test(contentType)
      : contentType.toLowerCase().includes(String(options.expectedContentType).toLowerCase());

    if (!isMatch) {
      throw new FetchError(`Unexpected Content-Type "${contentType}" (expected ${options.expectedContentType}) for ${cleanUrl}`, {
        status,
        code: 'INVALID_CONTENT_TYPE',
        retryable: false
      });
    }
  }

  // 4. Validate Content-Length if provided
  const contentLength = Number(response.headers.get('content-length'));
  if (contentLength && contentLength > maxSizeBytes) {
    throw new FetchError(`Feed payload size (${contentLength} bytes) exceeds limit (${maxSizeBytes} bytes).`, {
      status,
      code: 'PAYLOAD_TOO_LARGE',
      retryable: false
    });
  }

  // 5. Read body
  const text = await response.text();
  const downloadSize = Buffer.byteLength(text, 'utf8');

  if (downloadSize > maxSizeBytes) {
    throw new FetchError(`Downloaded feed (${downloadSize} bytes) exceeded safety size limit (${maxSizeBytes} bytes).`, {
      status,
      code: 'PAYLOAD_TOO_LARGE',
      retryable: false
    });
  }

  return {
    notModified: false,
    status,
    data: text,
    etag: response.headers.get('etag') || null,
    lastModified: response.headers.get('last-modified') || null,
    contentType,
    downloadSize,
    durationMs
  };
}

/**
 * Executes a feed fetch with automatic exponential backoff and jitter for transient errors.
 * 
 * @param {string} endpointUrl
 * @param {Object} [fetchOptions]
 * @param {Object} [retryOptions]
 * @param {number} [retryOptions.maxRetries=3]
 * @param {number} [retryOptions.baseDelayMs=500]
 * @returns {Promise<any>}
 */
export async function fetchWithRetry(endpointUrl, fetchOptions = {}, retryOptions = {}) {
  const maxRetries = Math.max(0, Math.min(5, Number(retryOptions.maxRetries ?? 3)));
  const baseDelayMs = Math.max(50, Number(retryOptions.baseDelayMs) || 500);

  let attempt = 0;
  while (true) {
    try {
      return await fetchFeedWithCache(endpointUrl, fetchOptions);
    } catch (err) {
      attempt++;
      if (!err.retryable || attempt > maxRetries) {
        throw err;
      }

      // Calculate backoff with jitter: delay = base * 2^(attempt-1) + jitter
      const jitter = Math.random() * (baseDelayMs * 0.5);
      const delay = (baseDelayMs * Math.pow(2, attempt - 1)) + jitter;

      if (process.env.NODE_ENV !== 'test') {
        console.warn(`ScamShield Feed Retry [attempt ${attempt}/${maxRetries}] for ${sanitizeEndpointUrl(endpointUrl)} after ${Math.round(delay)}ms: ${err.message}`);
      }

      await new Promise(resolve => setTimeout(resolve, delay));
    }
  }
}


/**
 * ScamShield AI - Threat Feed Fetcher & Incremental Synchronization
 * 
 * Safely retrieves official external threat feeds with:
 * 1. ETag (If-None-Match) & Last-Modified (If-Modified-Since) incremental HTTP caching.
 * 2. HTTP 304 Not Modified detection to avoid redundant download and parse cycles.
 * 3. Enforced timeout deadlines and streaming response size limits (default 8MB for Render safety).
 * 4. Content-Type and HTTP status validation.
 * 5. Categorized failure handling (429 Rate Limit, 401/403 Auth, 404 Missing, 5xx Server Error).
 * 6. Exponential backoff with jitter for transient provider failures.
 * 7. Safeguard 8: NEVER visits, resolves, or crawls untrusted target domains.
 */

export const DEFAULT_FETCH_TIMEOUT_MS = 30 * 1000; // 30s
export const DEFAULT_MAX_SIZE_BYTES = 8 * 1024 * 1024; // 8MB conservative limit for Render Free tier
export const MAX_SAFE_SIZE_BYTES = 16 * 1024 * 1024; // 16MB hard ceiling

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
 * Safely cancels an unread or partially read HTTP response body so sockets and native buffers
 * are released immediately.
 * @param {any} response
 */
export async function cancelResponseBody(response) {
  try {
    if (response?.body && typeof response.body.cancel === 'function') {
      await response.body.cancel();
    }
  } catch {
    // Ignore stream cancellation errors during cleanup
  }
}

/**
 * Reads a response body as UTF-8 text while enforcing a strict byte ceiling (and optional line ceiling)
 * incrementally during streaming so oversized payloads are aborted before full heap allocation.
 *
 * @param {any} response
 * @param {number} [maxSizeBytes=DEFAULT_MAX_SIZE_BYTES]
 * @param {Object} [options]
 * @param {AbortController} [options.abortController]
 * @param {number | null} [options.maxLines]
 * @returns {Promise<{ text: string, byteLength: number, truncatedByLines: boolean }>}
 */
export async function readResponseTextWithLimit(response, maxSizeBytes = DEFAULT_MAX_SIZE_BYTES, options = {}) {
  if (!response || typeof response !== 'object') {
    throw new FetchError('Unexpected empty response from feed provider.', {
      status: 0,
      code: 'INVALID_RESPONSE',
      retryable: false
    });
  }

  const limit = Number.isFinite(Number(maxSizeBytes)) && Number(maxSizeBytes) > 0
    ? Math.floor(Number(maxSizeBytes))
    : DEFAULT_MAX_SIZE_BYTES;
  const maxLines = Number.isInteger(options.maxLines) && options.maxLines > 0
    ? options.maxLines
    : null;
  const status = Number(response.status) || 200;

  // Reject immediately if Content-Length header already exceeds ceiling
  const rawContentLength = response.headers && typeof response.headers.get === 'function'
    ? response.headers.get('content-length')
    : null;
  if (rawContentLength !== null && rawContentLength !== '') {
    const contentLength = Number(rawContentLength);
    if (Number.isFinite(contentLength) && contentLength > limit) {
      await cancelResponseBody(response);
      try { options.abortController?.abort(); } catch {}
      throw new FetchError(`Feed payload size (${contentLength} bytes) exceeds limit (${limit} bytes).`, {
        status,
        code: 'PAYLOAD_TOO_LARGE',
        retryable: false
      });
    }
  }

  // Preferred path: Stream response body incrementally to enforce byte limit before allocating full text
  if (response.body && typeof response.body.getReader === 'function') {
    const reader = response.body.getReader();
    let decoder = new TextDecoder('utf-8');
    let text = '';
    let totalBytes = 0;
    let linesCollected = 0;
    let truncatedByLines = false;

    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!value) continue;

        const chunkBytes = typeof value === 'string'
          ? Buffer.byteLength(value, 'utf8')
          : (value.byteLength ?? Buffer.byteLength(value));

        totalBytes += chunkBytes;
        if (totalBytes > limit) {
          text = '';
          decoder = null;
          try { await reader.cancel('Payload size limit exceeded'); } catch {}
          try { options.abortController?.abort(); } catch {}
          throw new FetchError(`Downloaded feed (${totalBytes} bytes) exceeded safety size limit (${limit} bytes).`, {
            status,
            code: 'PAYLOAD_TOO_LARGE',
            retryable: false
          });
        }

        const decodedChunk = typeof value === 'string'
          ? value
          : decoder.decode(value, { stream: true });

        if (maxLines) {
          const remainingLines = maxLines - linesCollected;
          if (remainingLines <= 0) {
            truncatedByLines = true;
            try { await reader.cancel('Max line cap reached'); } catch {}
            try { options.abortController?.abort(); } catch {}
            break;
          }

          let newlineCount = 0;
          let cutoffIdx = -1;
          for (let i = 0; i < decodedChunk.length; i++) {
            if (decodedChunk.charCodeAt(i) === 10) {
              newlineCount++;
              if (newlineCount >= remainingLines) {
                cutoffIdx = i + 1;
                break;
              }
            }
          }

          if (cutoffIdx !== -1) {
            text += decodedChunk.slice(0, cutoffIdx);
            linesCollected += remainingLines;
            truncatedByLines = true;
            try { await reader.cancel('Max line cap reached'); } catch {}
            try { options.abortController?.abort(); } catch {}
            break;
          }

          text += decodedChunk;
          linesCollected += newlineCount;
        } else {
          text += decodedChunk;
        }
      }

      if (decoder && !truncatedByLines) {
        text += decoder.decode();
      }
      decoder = null;

      return { text, byteLength: totalBytes, truncatedByLines };
    } catch (err) {
      text = '';
      decoder = null;
      if (err instanceof FetchError) throw err;
      if (err?.name === 'AbortError' && truncatedByLines) {
        return { text, byteLength: totalBytes, truncatedByLines: true };
      }
      throw err;
    }
  }

  // Secondary stream path: AsyncIterable body (e.g. Node stream)
  if (response.body && typeof response.body[Symbol.asyncIterator] === 'function') {
    let decoder = new TextDecoder('utf-8');
    let text = '';
    let totalBytes = 0;

    try {
      for await (const chunk of response.body) {
        if (!chunk) continue;
        const chunkBytes = typeof chunk === 'string'
          ? Buffer.byteLength(chunk, 'utf8')
          : (chunk.byteLength ?? Buffer.byteLength(chunk));
        totalBytes += chunkBytes;

        if (totalBytes > limit) {
          text = '';
          decoder = null;
          await cancelResponseBody(response);
          try { options.abortController?.abort(); } catch {}
          throw new FetchError(`Downloaded feed (${totalBytes} bytes) exceeded safety size limit (${limit} bytes).`, {
            status,
            code: 'PAYLOAD_TOO_LARGE',
            retryable: false
          });
        }

        text += typeof chunk === 'string' ? chunk : decoder.decode(chunk, { stream: true });
      }
      text += decoder.decode();
      decoder = null;
      return { text, byteLength: totalBytes, truncatedByLines: false };
    } catch (err) {
      text = '';
      decoder = null;
      if (err instanceof FetchError) throw err;
      throw err;
    }
  }

  // Fallback for test mocks that provide response.text() without a ReadableStream body
  if (typeof response.text === 'function') {
    const text = await response.text();
    if (typeof text !== 'string') {
      throw new FetchError('Malformed feed response: expected text payload.', {
        status,
        code: 'INVALID_PAYLOAD',
        retryable: false
      });
    }
    const byteLength = Buffer.byteLength(text, 'utf8');
    if (byteLength > limit) {
      throw new FetchError(`Downloaded feed (${byteLength} bytes) exceeded safety size limit (${limit} bytes).`, {
        status,
        code: 'PAYLOAD_TOO_LARGE',
        retryable: false
      });
    }
    return { text, byteLength, truncatedByLines: false };
  }

  throw new FetchError('Feed response does not expose a readable body or text payload.', {
    status,
    code: 'INVALID_RESPONSE',
    retryable: false
  });
}

/**
 * Reads a binary response body into a Buffer while enforcing a strict byte ceiling before concatenation.
 *
 * @param {any} response
 * @param {number} [maxSizeBytes=DEFAULT_MAX_SIZE_BYTES]
 * @param {Object} [options]
 * @param {AbortController} [options.abortController]
 * @returns {Promise<Buffer>}
 */
export async function readResponseBufferWithLimit(response, maxSizeBytes = DEFAULT_MAX_SIZE_BYTES, options = {}) {
  if (!response || typeof response !== 'object') {
    throw new FetchError('Unexpected empty response from feed provider.', {
      status: 0,
      code: 'INVALID_RESPONSE',
      retryable: false
    });
  }

  const limit = Number.isFinite(Number(maxSizeBytes)) && Number(maxSizeBytes) > 0
    ? Math.floor(Number(maxSizeBytes))
    : DEFAULT_MAX_SIZE_BYTES;
  const status = Number(response.status) || 200;

  const rawContentLength = response.headers && typeof response.headers.get === 'function'
    ? response.headers.get('content-length')
    : null;
  if (rawContentLength !== null && rawContentLength !== '') {
    const contentLength = Number(rawContentLength);
    if (Number.isFinite(contentLength) && contentLength > limit) {
      await cancelResponseBody(response);
      try { options.abortController?.abort(); } catch {}
      throw new FetchError(`Feed payload size (${contentLength} bytes) exceeds limit (${limit} bytes).`, {
        status,
        code: 'PAYLOAD_TOO_LARGE',
        retryable: false
      });
    }
  }

  if (response.body && typeof response.body.getReader === 'function') {
    const reader = response.body.getReader();
    const chunks = [];
    let totalBytes = 0;

    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!value) continue;

        const buf = Buffer.isBuffer(value) ? value : Buffer.from(value);
        totalBytes += buf.byteLength;
        if (totalBytes > limit) {
          chunks.length = 0;
          try { await reader.cancel('Payload size limit exceeded'); } catch {}
          try { options.abortController?.abort(); } catch {}
          throw new FetchError(`Downloaded feed (${totalBytes} bytes) exceeded safety size limit (${limit} bytes).`, {
            status,
            code: 'PAYLOAD_TOO_LARGE',
            retryable: false
          });
        }
        chunks.push(buf);
      }

      const combined = Buffer.concat(chunks, totalBytes);
      chunks.length = 0;
      return combined;
    } catch (err) {
      chunks.length = 0;
      if (err instanceof FetchError) throw err;
      throw err;
    }
  }

  if (typeof response.arrayBuffer === 'function') {
    const arrayBuf = await response.arrayBuffer();
    const buf = Buffer.isBuffer(arrayBuf) ? arrayBuf : Buffer.from(arrayBuf);
    if (buf.byteLength > limit) {
      throw new FetchError(`Downloaded feed (${buf.byteLength} bytes) exceeded safety size limit (${limit} bytes).`, {
        status,
        code: 'PAYLOAD_TOO_LARGE',
        retryable: false
      });
    }
    return buf;
  }

  throw new FetchError('Feed response does not expose a readable binary body.', {
    status,
    code: 'INVALID_RESPONSE',
    retryable: false
  });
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
 * Streams response body incrementally to enforce size limits before full heap allocation.
 * 
 * @param {string} endpointUrl
 * @param {Object} [options]
 * @param {string} [options.etag] - Stored ETag from previous synchronization
 * @param {string} [options.lastModified] - Stored Last-Modified from previous synchronization
 * @param {number} [options.timeoutMs=30000] - Timeout in milliseconds
 * @param {number} [options.maxSizeBytes=8388608] - Maximum response size
 * @param {number} [options.maxLines] - Optional line limit for line-delimited feeds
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
 *   durationMs: number,
 *   truncatedByLines?: boolean
 * }>}
 */
export async function fetchFeedWithCache(endpointUrl, options = {}) {
  const url = String(endpointUrl || '').trim();
  if (!url) {
    throw new FetchError('Endpoint URL is required.', { code: 'INVALID_URL', retryable: false });
  }

  const timeoutMs = Math.max(50, Number(options.timeoutMs) || DEFAULT_FETCH_TIMEOUT_MS);
  const rawMaxBytes = Number(options.maxSizeBytes);
  const maxSizeBytes = Number.isFinite(rawMaxBytes) && rawMaxBytes > 0
    ? Math.floor(rawMaxBytes)
    : DEFAULT_MAX_SIZE_BYTES;
  const maxLines = Number.isInteger(options.maxLines) && options.maxLines > 0
    ? options.maxLines
    : null;
  const fetchFn = options.customFetch || globalThis.fetch;

  if (typeof fetchFn !== 'function') {
    throw new FetchError('No fetch implementation available.', { code: 'FETCH_UNAVAILABLE', retryable: false });
  }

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
  const cleanUrl = sanitizeEndpointUrl(url);
  const abortController = new AbortController();
  let timedOut = false;
  const timeoutTimer = setTimeout(() => {
    timedOut = true;
    abortController.abort(new DOMException(`Timed out after ${timeoutMs}ms`, 'TimeoutError'));
  }, timeoutMs);
  timeoutTimer.unref?.();

  let response;
  try {
    try {
      response = await fetchFn(url, {
        method: 'GET',
        headers,
        signal: abortController.signal
      });
    } catch (err) {
      const isTimeout = timedOut || err?.name === 'TimeoutError' || err?.name === 'AbortError';
      throw new FetchError(
        isTimeout
          ? `Provider request timed out after ${timeoutMs}ms: ${cleanUrl}`
          : `Network connection failed: ${err?.message || 'Unknown network error'}`,
        {
          status: isTimeout ? 504 : 0,
          code: isTimeout ? 'TIMEOUT' : 'NETWORK_ERROR',
          retryable: true
        }
      );
    }

    if (!response || typeof response !== 'object') {
      throw new FetchError(`Invalid empty response from ${cleanUrl}`, {
        status: 0,
        code: 'INVALID_RESPONSE',
        retryable: true
      });
    }

    const getHeader = (name) => (response.headers && typeof response.headers.get === 'function' ? response.headers.get(name) : null);

    // 1. Handle HTTP 304 Not Modified (Incremental synchronization hit)
    if (response.status === 304) {
      await cancelResponseBody(response);
      return {
        notModified: true,
        status: 304,
        data: null,
        etag: options.etag || null,
        lastModified: options.lastModified || null,
        contentType: getHeader('content-type') || null,
        downloadSize: 0,
        durationMs: Date.now() - startTime
      };
    }

    // 2. Handle HTTP Status codes
    const status = Number(response.status) || 0;

    if (status === 429) {
      const retryAfter = getHeader('retry-after') || null;
      await cancelResponseBody(response);
      throw new FetchError(`Rate limit exceeded (HTTP 429) for ${cleanUrl}`, {
        status,
        code: 'RATE_LIMITED',
        retryable: true,
        retryAfter
      });
    }

    if (status === 401 || status === 403) {
      await cancelResponseBody(response);
      throw new FetchError(`Authentication failure (HTTP ${status}) for ${cleanUrl}. Check API key and licensing configuration.`, {
        status,
        code: 'AUTH_FAILED',
        retryable: false // Never repeatedly hammer invalid credentials
      });
    }

    if (status === 404) {
      await cancelResponseBody(response);
      throw new FetchError(`Feed endpoint not found (HTTP 404): ${cleanUrl}`, {
        status,
        code: 'NOT_FOUND',
        retryable: false
      });
    }

    if (status >= 500) {
      await cancelResponseBody(response);
      throw new FetchError(`Provider upstream server error (HTTP ${status}) for ${cleanUrl}`, {
        status,
        code: 'SERVER_ERROR',
        retryable: true
      });
    }

    if (!response.ok) {
      await cancelResponseBody(response);
      throw new FetchError(`Provider returned unexpected HTTP ${status} for ${cleanUrl}`, {
        status,
        code: `HTTP_${status}`,
        retryable: false
      });
    }

    // 3. Validate Content-Type if specified
    const contentType = getHeader('content-type') || '';
    if (options.expectedContentType) {
      const isMatch = options.expectedContentType instanceof RegExp
        ? options.expectedContentType.test(contentType)
        : contentType.toLowerCase().includes(String(options.expectedContentType).toLowerCase());

      if (!isMatch) {
        await cancelResponseBody(response);
        throw new FetchError(`Unexpected Content-Type "${contentType}" (expected ${options.expectedContentType}) for ${cleanUrl}`, {
          status,
          code: 'INVALID_CONTENT_TYPE',
          retryable: false
        });
      }
    }

    // 4 & 5. Stream body with strict incremental byte limit enforcement
    let readResult;
    try {
      readResult = await readResponseTextWithLimit(response, maxSizeBytes, {
        abortController,
        maxLines
      });
    } catch (err) {
      if (err instanceof FetchError) throw err;
      const isTimeout = timedOut || err?.name === 'TimeoutError' || err?.name === 'AbortError';
      throw new FetchError(
        isTimeout
          ? `Provider response stream timed out after ${timeoutMs}ms: ${cleanUrl}`
          : `Failed reading feed response body: ${err?.message || 'Stream error'}`,
        {
          status: isTimeout ? 504 : status,
          code: isTimeout ? 'TIMEOUT' : 'STREAM_ERROR',
          retryable: isTimeout
        }
      );
    }

    return {
      notModified: false,
      status,
      data: readResult.text,
      etag: getHeader('etag') || null,
      lastModified: getHeader('last-modified') || null,
      contentType,
      downloadSize: readResult.byteLength,
      durationMs: Date.now() - startTime,
      ...(readResult.truncatedByLines ? { truncatedByLines: true } : {})
    };
  } finally {
    clearTimeout(timeoutTimer);
  }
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


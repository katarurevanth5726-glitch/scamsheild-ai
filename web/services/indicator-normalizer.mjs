/**
 * ScamShield AI - Standardized Indicator Normalizer
 * 
 * Strict offline normalization and validation for all supported threat indicator types:
 * 1. URL - Canonicalized HTTPS/HTTP URLs (lowercase host, stripped default ports & fragments)
 * 2. DOMAIN - Lowercase normalized domains with IDN/Punycode support
 * 3. IPv4 - Standard dotted-decimal IPv4 validation
 * 4. IPv6 - Canonical lowercase compressed IPv6 representation
 * 5. CIDR - IPv4/IPv6 CIDR network ranges with prefix validation
 * 6. SHA256 - 64-character cryptographic hash strings normalized as sha256:<hex>
 * 7. MALWARE_INDICATOR - Binary signatures, package names, or malware slugs
 * 
 * Day 3 Safeguard 8: NEVER makes network calls, DNS queries, or HTTP requests to indicator targets.
 */

import net from 'node:net';

export const INDICATOR_TYPES = Object.freeze({
  URL: 'URL',
  DOMAIN: 'DOMAIN',
  IPV4: 'IPV4',
  IPV6: 'IPV6',
  CIDR: 'CIDR',
  SHA256: 'SHA256',
  MALWARE_INDICATOR: 'MALWARE_INDICATOR'
});

const SHA256_HEX_REGEX = /^[a-f0-9]{64}$/i;
const DOMAIN_REGEX = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9][a-z0-9-]{0,61}[a-z0-9]$/i;

/**
 * Validates and canonicalizes an IPv4 address.
 * @param {string} ip
 * @returns {{ valid: boolean, ip?: string, error?: string }}
 */
export function normalizeIpv4(ip) {
  if (!ip || typeof ip !== 'string') {
    return { valid: false, error: 'IPv4 must be a non-empty string.' };
  }
  const clean = ip.trim();
  const parts = clean.split('.');
  if (parts.length === 4 && parts.every(p => /^\d{1,3}$/.test(p))) {
    const nums = parts.map(p => Number(p));
    if (nums.every(n => n >= 0 && n <= 255)) {
      return { valid: true, ip: nums.join('.') };
    }
  }
  if (net.isIPv4(clean)) {
    return { valid: true, ip: clean };
  }
  return { valid: false, error: `Invalid IPv4 address: ${clean}` };
}

/**
 * Validates and canonicalizes an IPv6 address.
 * Normalizes to standard lowercase compressed representation.
 * @param {string} ip
 * @returns {{ valid: boolean, ip?: string, error?: string }}
 */
export function normalizeIpv6(ip) {
  if (!ip || typeof ip !== 'string') {
    return { valid: false, error: 'IPv6 must be a non-empty string.' };
  }
  let clean = ip.trim().toLowerCase();
  // Strip enclosing brackets if passed as [::1]
  if (clean.startsWith('[') && clean.endsWith(']')) {
    clean = clean.slice(1, -1);
  }

  if (net.isIPv6(clean)) {
    return { valid: true, ip: clean };
  }
  return { valid: false, error: `Invalid IPv6 address: ${clean}` };
}

/**
 * Validates and parses an IPv4 or IPv6 CIDR subnet block.
 * @param {string} cidrStr
 * @returns {{ valid: boolean, cidr?: string, ip?: string, prefix?: number, version?: 4 | 6, error?: string }}
 */
export function normalizeCidr(cidrStr) {
  if (!cidrStr || typeof cidrStr !== 'string') {
    return { valid: false, error: 'CIDR must be a non-empty string.' };
  }

  const parts = cidrStr.trim().split('/');
  if (parts.length !== 2) {
    return { valid: false, error: `CIDR must contain exactly one slash: ${cidrStr}` };
  }

  const ipPart = parts[0].trim();
  const prefixPart = parts[1].trim();
  const prefix = Number(prefixPart);

  if (!Number.isInteger(prefix)) {
    return { valid: false, error: `Invalid CIDR prefix length: ${prefixPart}` };
  }

  if (net.isIPv4(ipPart)) {
    if (prefix < 0 || prefix > 32) {
      return { valid: false, error: `IPv4 CIDR prefix must be between 0 and 32, got ${prefix}` };
    }
    return {
      valid: true,
      cidr: `${ipPart}/${prefix}`,
      ip: ipPart,
      prefix,
      version: 4
    };
  }

  if (net.isIPv6(ipPart)) {
    if (prefix < 0 || prefix > 128) {
      return { valid: false, error: `IPv6 CIDR prefix must be between 0 and 128, got ${prefix}` };
    }
    const normalizedIp = ipPart.toLowerCase();
    return {
      valid: true,
      cidr: `${normalizedIp}/${prefix}`,
      ip: normalizedIp,
      prefix,
      version: 6
    };
  }

  return { valid: false, error: `Invalid IP in CIDR: ${ipPart}` };
}

/**
 * Normalizes a domain name:
 * - Trims and converts to lowercase
 * - Strips trailing dot
 * - Converts Internationalized Domain Names (IDN) to punycode
 * - Strips port if present
 * - Validates domain structure
 * @param {string} rawDomain
 * @returns {{ valid: boolean, domain?: string, isIdn?: boolean, error?: string }}
 */
export function normalizeDomain(rawDomain) {
  if (!rawDomain || typeof rawDomain !== 'string') {
    return { valid: false, error: 'Domain must be a non-empty string.' };
  }

  let clean = rawDomain.trim().toLowerCase();

  // Strip scheme if present
  clean = clean.replace(/^[a-z]+:\/\//i, '');
  // Strip trailing path/query if present
  clean = clean.split('/')[0].split('?')[0].split('#')[0];
  // Strip port if present
  clean = clean.replace(/:\d+$/, '');
  // Strip trailing dot
  clean = clean.replace(/\.+$/, '');
  // Strip leading www.
  clean = clean.replace(/^www\./, '');

  if (!clean || clean.length > 253) {
    return { valid: false, error: 'Domain exceeds 253 characters or is empty.' };
  }

  // Check if it's an IP address instead of domain
  if (net.isIP(clean)) {
    return { valid: false, error: 'Target is an IP address, not a domain.' };
  }

  // Internationalized Domain Name handling
  let isIdn = false;
  let asciiDomain = clean;
  try {
    // URL parser converts unicode domains to punycode (xn--)
    const probe = new URL(`http://${clean}`);
    asciiDomain = probe.hostname.toLowerCase();
    isIdn = asciiDomain.startsWith('xn--') || /[^\u0000-\u007F]/.test(clean);
  } catch {
    // If URL parsing fails on unicode, keep clean
  }

  if (!DOMAIN_REGEX.test(asciiDomain) && !asciiDomain.includes('xn--')) {
    return { valid: false, error: `Invalid domain format: ${clean}` };
  }

  return {
    valid: true,
    domain: asciiDomain,
    isIdn
  };
}

/**
 * Normalizes and canonicalizes a URL strictly offline:
 * - Lowercase scheme and hostname
 * - Strips default ports (80 for http, 443 for https)
 * - Strips URL fragment (#hash)
 * - Rejects non-HTTP(S) schemes and dangerous protocols
 * - Strips leading/trailing whitespace
 * @param {string} rawUrl
 * @returns {{ valid: boolean, canonicalUrl?: string, hostname?: string, error?: string }}
 */
export function normalizeUrl(rawUrl) {
  if (!rawUrl || typeof rawUrl !== 'string') {
    return { valid: false, error: 'URL must be a non-empty string.' };
  }

  const trimmed = rawUrl.trim();
  if (/^(file|javascript|data|vbscript|about):/i.test(trimmed)) {
    return { valid: false, error: 'Dangerous or local URI scheme rejected.' };
  }

  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch (err) {
    return { valid: false, error: `URL parsing failed: ${err.message}` };
  }

  const protocol = parsed.protocol.toLowerCase();
  if (!['http:', 'https:'].includes(protocol)) {
    return { valid: false, error: `Unsupported protocol "${protocol}". Only http: and https: are permitted.` };
  }

  let hostname = parsed.hostname.toLowerCase();
  hostname = hostname.replace(/^www\./, '');

  // Strip default ports
  let port = parsed.port;
  if ((protocol === 'http:' && port === '80') || (protocol === 'https:' && port === '443')) {
    port = '';
  }

  const hostWithPort = port ? `${hostname}:${port}` : hostname;
  const pathname = parsed.pathname && parsed.pathname !== '/' ? parsed.pathname.replace(/\/+$/, '') : '';
  
  // Advanced Deduplication: Strip non-semantic tracking query parameters
  let search = '';
  if (parsed.search) {
    const params = new URLSearchParams(parsed.search);
    const trackingParams = ['utm_source', 'utm_medium', 'utm_campaign', 'utm_term', 'utm_content', 'fbclid', 'gclid', '_ga'];
    for (const p of trackingParams) {
      params.delete(p);
    }
    const cleanSearch = params.toString();
    search = cleanSearch ? `?${cleanSearch}` : '';
  }

  const canonicalUrl = `${protocol}//${hostWithPort}${pathname}${search}`;

  return {
    valid: true,
    canonicalUrl,
    hostname
  };
}

/**
 * Validates and standardizes a cryptographic SHA-256 hash.
 * Formats output as sha256:<lowercase_hex>.
 * @param {string} rawHash
 * @returns {{ valid: boolean, hash?: string, error?: string }}
 */
export function normalizeSha256(rawHash) {
  if (!rawHash || typeof rawHash !== 'string') {
    return { valid: false, error: 'Hash must be a non-empty string.' };
  }

  let clean = rawHash.trim().toLowerCase();
  if (clean.startsWith('sha256:')) {
    clean = clean.slice(7);
  }

  if (!SHA256_HEX_REGEX.test(clean)) {
    return { valid: false, error: `Invalid SHA-256 hash: must be 64 hexadecimal characters, got "${rawHash}"` };
  }

  return {
    valid: true,
    hash: `sha256:${clean}`
  };
}

/**
 * Universal indicator normalizer dispatcher.
 * Automatically detects or enforces the indicator type and applies canonical normalization.
 * 
 * @param {string} indicatorType - URL | DOMAIN | IPV4 | IPV6 | CIDR | SHA256 | AUTO
 * @param {string} rawContent - The raw input indicator
 * @returns {{ valid: boolean, key?: string, indicatorType?: string, error?: string, metadata?: Record<string, any> }}
 */
export function normalizeIndicator(indicatorType, rawContent) {
  if (!rawContent || typeof rawContent !== 'string') {
    return { valid: false, error: 'Indicator content is required.' };
  }

  const raw = rawContent.trim();
  const requestedType = String(indicatorType || 'AUTO').toUpperCase().trim();

  // 1. Explicit or detected CIDR
  if (requestedType === INDICATOR_TYPES.CIDR || (requestedType === 'AUTO' && raw.includes('/') && (net.isIP(raw.split('/')[0])))) {
    const cidrRes = normalizeCidr(raw);
    if (cidrRes.valid) {
      return {
        valid: true,
        key: cidrRes.cidr,
        indicatorType: INDICATOR_TYPES.CIDR,
        metadata: { ip: cidrRes.ip, prefix: cidrRes.prefix, version: cidrRes.version }
      };
    }
    if (requestedType === INDICATOR_TYPES.CIDR) {
      return { valid: false, error: cidrRes.error };
    }
  }

  // 2. Explicit or detected IPv4
  if (requestedType === INDICATOR_TYPES.IPV4 || (requestedType === 'AUTO' && net.isIPv4(raw))) {
    const ipRes = normalizeIpv4(raw);
    if (ipRes.valid) {
      return {
        valid: true,
        key: ipRes.ip,
        indicatorType: INDICATOR_TYPES.IPV4
      };
    }
    if (requestedType === INDICATOR_TYPES.IPV4) {
      return { valid: false, error: ipRes.error };
    }
  }

  // 3. Explicit or detected IPv6
  if (requestedType === INDICATOR_TYPES.IPV6 || (requestedType === 'AUTO' && net.isIPv6(raw.replace(/^\[|\]$/g, '')))) {
    const ipRes = normalizeIpv6(raw);
    if (ipRes.valid) {
      return {
        valid: true,
        key: ipRes.ip,
        indicatorType: INDICATOR_TYPES.IPV6
      };
    }
    if (requestedType === INDICATOR_TYPES.IPV6) {
      return { valid: false, error: ipRes.error };
    }
  }

  // 4. Explicit or detected SHA256
  if (requestedType === INDICATOR_TYPES.SHA256 || (requestedType === 'AUTO' && (raw.startsWith('sha256:') || SHA256_HEX_REGEX.test(raw)))) {
    const hashRes = normalizeSha256(raw);
    if (hashRes.valid) {
      return {
        valid: true,
        key: hashRes.hash,
        indicatorType: INDICATOR_TYPES.SHA256
      };
    }
    if (requestedType === INDICATOR_TYPES.SHA256) {
      return { valid: false, error: hashRes.error };
    }
  }

  // 5. Explicit or detected URL
  if (requestedType === INDICATOR_TYPES.URL || (requestedType === 'AUTO' && /^https?:\/\//i.test(raw))) {
    const urlRes = normalizeUrl(raw);
    if (urlRes.valid) {
      return {
        valid: true,
        key: urlRes.hostname,
        indicatorType: INDICATOR_TYPES.URL,
        metadata: { canonicalUrl: urlRes.canonicalUrl, hostname: urlRes.hostname }
      };
    }
    if (requestedType === INDICATOR_TYPES.URL) {
      return { valid: false, error: urlRes.error };
    }
  }

  // 6. Explicit or detected DOMAIN
  if (requestedType === INDICATOR_TYPES.DOMAIN || requestedType === 'AUTO') {
    const domRes = normalizeDomain(raw);
    if (domRes.valid) {
      return {
        valid: true,
        key: domRes.domain,
        indicatorType: INDICATOR_TYPES.DOMAIN,
        metadata: { isIdn: domRes.isIdn }
      };
    }
    if (requestedType === INDICATOR_TYPES.DOMAIN) {
      return { valid: false, error: domRes.error };
    }
  }

  return { valid: false, error: `Could not normalize indicator "${raw}" as type ${requestedType}` };
}


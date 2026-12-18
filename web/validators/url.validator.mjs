/**
 * ScamShield AI - SSRF Protection and URL Validator
 * Module 2 & Centralized Validation Engine
 */

import dns from 'node:dns/promises';

// Blocked private IPv4 ranges, loopbacks, link-local, cloud metadata
const IPV4_BLOCKED_RANGES = [
  { prefix: '127.', mask: 8, name: 'Loopback (127.0.0.0/8)' },
  { prefix: '10.', mask: 8, name: 'Private-Use (10.0.0.0/8)' },
  { prefix: '172.', min2: 16, max2: 31, name: 'Private-Use (172.16.0.0/12)' },
  { prefix: '192.168.', name: 'Private-Use (192.168.0.0/16)' },
  { prefix: '169.254.', name: 'Link-Local / Cloud Metadata (169.254.0.0/16)' },
  { prefix: '0.', name: 'Current Network (0.0.0.0/8)' },
  { prefix: '100.64.', name: 'Shared Address Space / CGNAT (100.64.0.0/10)' },
  { prefix: '198.18.', name: 'Benchmarking (198.18.0.0/15)' },
  { prefix: '198.19.', name: 'Benchmarking (198.18.0.0/15)' },
  { prefix: '224.', name: 'Multicast (224.0.0.0/4)' },
  { prefix: '240.', name: 'Reserved (240.0.0.0/4)' },
  { prefix: '255.255.255.255', name: 'Broadcast' }
];

const BLOCKED_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'ip6-localhost',
  'ip6-loopback',
  'metadata.google.internal',
  'metadata.local',
  'instance-data',
  '169.254.169.254',
  '100.100.100.200' // Alibaba cloud metadata
]);

const BLOCKED_DOMAIN_SUFFIXES = [
  '.nip.io',
  '.sslip.io',
  '.localtest.me',
  '.lvh.me',
  '.vcap.me',
  '.internal',
  '.local',
  '.localhost'
];

const ALLOWED_PROTOCOLS = new Set(['http:', 'https:']);
const DISALLOWED_SCHEMES = new Set(['javascript:', 'data:', 'file:', 'ftp:', 'gopher:', 'ws:', 'wss:', 'ldap:', 'dict:']);

const KNOWN_SHORTENERS = new Set([
  'bit.ly', 'tinyurl.com', 't.co', 'shorturl.at', 'is.gd', 'buff.ly',
  'ow.ly', 'cutt.ly', 'rb.gy', 'goo.gl', 'v.gd', 'tr.ee'
]);

const SENSITIVE_KEYWORDS = [
  'login', 'verify', 'kyc', 'refund', 'reward', 'security', 'account',
  'authenticate', 'support', 'password', 'banking', 'wallet', 'update-pan'
];

/**
 * Validates if an IP address is private, loopback, or cloud metadata (SSRF check).
 * @param {string} ip
 * @returns {{ isBlocked: boolean, reason?: string }}
 */
export function checkIpSsrf(ip) {
  if (!ip || typeof ip !== 'string') return { isBlocked: false };
  let cleanIp = ip.trim().replace(/^\[|\]$/g, '').toLowerCase();

  // Normalize IPv4-mapped IPv6 formats (e.g. ::ffff:7f00:1 or ::ffff:127.0.0.1)
  const v4MappedHex = cleanIp.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i);
  if (v4MappedHex) {
    const p0 = parseInt(v4MappedHex[1], 16) >> 8;
    const p1 = parseInt(v4MappedHex[1], 16) & 0xff;
    const p2 = parseInt(v4MappedHex[2], 16) >> 8;
    const p3 = parseInt(v4MappedHex[2], 16) & 0xff;
    cleanIp = `${p0}.${p1}.${p2}.${p3}`;
  } else {
    const v4MappedDot = cleanIp.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/i);
    if (v4MappedDot) cleanIp = v4MappedDot[1];
  }

  // IPv6 loopback, unspecified, and link-local
  if (cleanIp === '::1' || cleanIp === '0:0:0:0:0:0:0:1' || cleanIp === '::' || cleanIp === '0:0:0:0:0:0:0:0') {
    return { isBlocked: true, reason: 'IPv6 loopback or unspecified address is blocked.' };
  }
  if (cleanIp.startsWith('fe80:') || cleanIp.startsWith('fc00:') || cleanIp.startsWith('fd00:')) {
    return { isBlocked: true, reason: 'IPv6 private or link-local address is blocked.' };
  }
  if (cleanIp.startsWith('ff')) {
    return { isBlocked: true, reason: 'IPv6 multicast address is blocked.' };
  }
  if (cleanIp.startsWith('2001:db8:') || cleanIp.startsWith('100::')) {
    return { isBlocked: true, reason: 'IPv6 documentation or discard prefix is blocked.' };
  }

  // IPv4 check
  const parts = cleanIp.split('.');
  if (parts.length === 4 && parts.every(p => /^\d+$/.test(p) && Number(p) >= 0 && Number(p) <= 255)) {
    const [p0, p1, p2, p3] = parts.map(Number);

    if (p0 === 127) {
      return { isBlocked: true, reason: 'Loopback IP range (127.0.0.0/8) is blocked.' };
    }
    if (p0 === 10) {
      return { isBlocked: true, reason: 'Private IP range (10.0.0.0/8) is blocked.' };
    }
    if (p0 === 172 && p1 >= 16 && p1 <= 31) {
      return { isBlocked: true, reason: 'Private IP range (172.16.0.0/12) is blocked.' };
    }
    if (p0 === 192 && p1 === 168) {
      return { isBlocked: true, reason: 'Private IP range (192.168.0.0/16) is blocked.' };
    }
    if (p0 === 169 && p1 === 254) {
      return { isBlocked: true, reason: 'Link-local / Cloud metadata IP range (169.254.0.0/16) is blocked.' };
    }
    if (p0 === 0) {
      return { isBlocked: true, reason: 'Current network (0.0.0.0/8) is blocked.' };
    }
    if (p0 >= 224) {
      return { isBlocked: true, reason: 'Multicast or reserved IP range is blocked.' };
    }
  }

  return { isBlocked: false };
}

/**
 * Validates a user-supplied URL string strictly according to ScamShield specifications.
 * @param {string} rawInput
 * @returns {{ valid: boolean, error?: string, url?: URL, indicators?: string[], details?: Record<string, any> }}
 */
export function validateUrl(rawInput) {
  if (rawInput === undefined || rawInput === null) {
    return { valid: false, error: 'Enter a website URL to analyze.' };
  }

  if (typeof rawInput !== 'string') {
    return { valid: false, error: 'URL must be a string.' };
  }

  const trimmed = rawInput.trim();
  if (!trimmed) {
    return { valid: false, error: 'Enter a website URL to analyze.' };
  }

  // Reject UPI IDs
  if (/^[a-zA-Z0-9.\-_]+@[a-zA-Z0-9.\-_]+$/.test(trimmed)) {
    return { valid: false, error: 'This appears to be a UPI ID. Please use the UPI & Payment Checker module.' };
  }

  // Reject UPI pay URIs
  if (/^upi:\/\//i.test(trimmed)) {
    return { valid: false, error: 'This is a UPI payment URI. Please use the UPI & Payment Checker module.' };
  }

  // Reject disallowed schemes
  const lower = trimmed.toLowerCase();
  for (const scheme of DISALLOWED_SCHEMES) {
    if (lower.startsWith(scheme)) {
      return { valid: false, error: `Scheme '${scheme}' is not allowed for security reasons. Only HTTP and HTTPS URLs are accepted.` };
    }
  }

  // Must not be random multi-word message text
  if (/\s{2,}/.test(trimmed) || (trimmed.includes(' ') && !trimmed.startsWith('http://') && !trimmed.startsWith('https://'))) {
    return { valid: false, error: 'Random text and messages are not accepted. Please enter a valid website URL or use the SMS & Message Analyzer.' };
  }

  let parsed;
  try {
    const hasScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed);
    const candidate = hasScheme ? trimmed : `https://${trimmed}`;
    parsed = new URL(candidate);
  } catch {
    return { valid: false, error: 'Invalid URL format. Please enter a valid HTTP or HTTPS website URL.' };
  }

  if (!ALLOWED_PROTOCOLS.has(parsed.protocol)) {
    return { valid: false, error: `Unsupported protocol '${parsed.protocol}'. Only HTTP and HTTPS are allowed.` };
  }

  const hostname = parsed.hostname;
  if (!hostname || hostname.length < 3) {
    return { valid: false, error: 'Invalid hostname in URL.' };
  }

  const cleanHostname = hostname.toLowerCase().replace(/^\[|\]$/g, '');

  // Check SSRF blocked hostnames
  if (BLOCKED_HOSTNAMES.has(hostname.toLowerCase()) || BLOCKED_HOSTNAMES.has(cleanHostname)) {
    return { valid: false, error: `Destination '${hostname}' is a restricted local or cloud metadata host and cannot be analyzed.` };
  }

  // Check DNS rebinding and local wildcard domains
  for (const suffix of BLOCKED_DOMAIN_SUFFIXES) {
    if (cleanHostname === suffix.slice(1) || cleanHostname.endsWith(suffix)) {
      return { valid: false, error: `Destination '${hostname}' uses a private or DNS-rebinding domain and cannot be analyzed.` };
    }
  }

  // Check IP SSRF
  const ipCheck = checkIpSsrf(hostname);
  if (ipCheck.isBlocked) {
    return { valid: false, error: `Restricted destination: ${ipCheck.reason}` };
  }

  // Hostname must contain at least one dot unless it's a valid public IP or IPv6
  const isIp = /^\d+\.\d+\.\d+\.\d+$/.test(cleanHostname) || hostname.startsWith('[');
  if (!isIp && !cleanHostname.includes('.')) {
    return { valid: false, error: 'Enter a valid domain name with an extension (e.g., example.com).' };
  }

  // Check for suspicious URL indicators
  const indicators = [];
  const details = {
    protocol: parsed.protocol,
    hostname: parsed.hostname,
    port: parsed.port || (parsed.protocol === 'https:' ? '443' : '80'),
    pathname: parsed.pathname,
    hasCredentials: !!(parsed.username || parsed.password),
    isPunycode: hostname.includes('xn--'),
    isShortener: KNOWN_SHORTENERS.has(hostname.toLowerCase()),
    isIpAddress: isIp,
    subdomainCount: hostname.split('.').length - 2
  };

  if (parsed.protocol === 'http:') {
    indicators.push('UNENCRYPTED_HTTP');
  }

  if (isIp) {
    indicators.push('IP_ADDRESS_HOST');
  }

  if (details.hasCredentials) {
    indicators.push('MISLEADING_URL_CREDENTIALS');
  }

  if (details.isPunycode) {
    indicators.push('ENCODED_PUNYCODE_DOMAIN');
  }

  if (details.isShortener) {
    indicators.push('SHORTENED_URL');
  }

  if (hostname.split('.').length > 4) {
    indicators.push('DEEPLY_NESTED_DOMAIN');
  }

  for (const keyword of SENSITIVE_KEYWORDS) {
    if (hostname.toLowerCase().includes(keyword)) {
      indicators.push('SENSITIVE_ACTION_DOMAIN');
      break;
    }
  }

  if (/\.apk(?:$|\?)/i.test(parsed.pathname) || /\.apk(?:$|\?)/i.test(trimmed)) {
    indicators.push('UNSOLICITED_APK_DOWNLOAD');
  }

  return {
    valid: true,
    url: parsed,
    indicators,
    details
  };
}

/**
 * Resolves an arbitrary domain's IP addresses and verifies it does not map to private/loopback/cloud metadata.
 * Provides active defense against DNS rebinding and internal network scanning.
 * @param {string} hostname
 * @returns {Promise<{ isBlocked: boolean, reason?: string, resolvedIps?: string[] }>}
 */
export async function resolveAndCheckDnsSsrf(hostname) {
  if (!hostname || typeof hostname !== 'string') return { isBlocked: false };
  const clean = hostname.trim().replace(/^\[|\]$/g, '').toLowerCase();

  // If directly an IP or blocked hostname
  const directCheck = checkIpSsrf(clean);
  if (directCheck.isBlocked) return directCheck;

  try {
    const records = await dns.lookup(clean, { all: true });
    const resolvedIps = records.map(r => r.address);
    for (const ip of resolvedIps) {
      const check = checkIpSsrf(ip);
      if (check.isBlocked) {
        return {
          isBlocked: true,
          reason: `Domain '${hostname}' resolves to restricted IP ${ip} (${check.reason}).`,
          resolvedIps
        };
      }
    }
    return { isBlocked: false, resolvedIps };
  } catch (err) {
    if (err.code === 'ENOTFOUND') {
      return { isBlocked: true, reason: `Domain '${hostname}' does not exist (NXDOMAIN).` };
    }
    return { isBlocked: false, warning: `DNS resolution skipped: ${err.message}` };
  }
}


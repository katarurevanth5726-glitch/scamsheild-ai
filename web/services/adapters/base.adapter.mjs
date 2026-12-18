/**
 * ScamShield AI - Base Threat Feed Adapter
 * Provides standardized interface, licensing enforcement, and safety guardrails for external feeds.
 */

export class LicensingError extends Error {
  constructor(message, sourceId) {
    super(message);
    this.name = 'LicensingError';
    this.sourceId = sourceId;
  }
}

export class SafetyError extends Error {
  constructor(message, indicator) {
    super(message);
    this.name = 'SafetyError';
    this.indicator = indicator;
  }
}

export class BaseFeedAdapter {
  /**
   * @param {Object} config
   * @param {string} config.sourceId
   * @param {string} config.name
   * @param {string} config.feedType
   * @param {string} config.licenseType
   * @param {boolean} config.commercialAllowed
   * @param {boolean} [config.attributionRequired]
   * @param {string} [config.attributionText]
   * @param {boolean} [config.requiresApiKey]
   * @param {string} [config.apiKeyEnvVar]
   * @param {Record<string, any>} [options]
   */
  constructor(config, options = {}) {
    if (!config.sourceId || typeof config.sourceId !== 'string') {
      throw new Error('Adapter requires a valid sourceId');
    }
    this.sourceId = config.sourceId.toLowerCase().trim();
    this.name = config.name || this.sourceId;
    this.feedType = config.feedType || 'API_JSON';
    this.licenseType = config.licenseType || 'Proprietary';
    this.commercialAllowed = Boolean(config.commercialAllowed);
    this.attributionRequired = Boolean(config.attributionRequired);
    this.attributionText = config.attributionText || null;
    this.requiresApiKey = Boolean(config.requiresApiKey);
    this.apiKeyEnvVar = config.apiKeyEnvVar || null;
    this.options = { ...options };
  }

  /**
   * Enforces licensing requirements before ingestion begins.
   * Throws LicensingError if commercial usage is prohibited or required key is missing.
   * @param {boolean} [isCommercialProduction=true]
   */
  checkLicensing(isCommercialProduction = true) {
    if (isCommercialProduction && !this.commercialAllowed) {
      throw new LicensingError(
        `Commercial ingestion forbidden: Feed source "${this.name}" (${this.sourceId}) is licensed under "${this.licenseType}" which prohibits commercial use without explicit commercial licensing.`,
        this.sourceId
      );
    }

    if (this.requiresApiKey && this.apiKeyEnvVar) {
      const key = process.env[this.apiKeyEnvVar] || this.options.apiKey;
      if (!key && this.options.requireKeyStrict !== false) {
        throw new LicensingError(
          `Missing required API key for "${this.name}": Expected environment variable "${this.apiKeyEnvVar}".`,
          this.sourceId
        );
      }
    }

    return true;
  }

  /**
   * Returns feed source registration document for feed_sources collection.
   * @returns {Record<string, any>}
   */
  getSourceMetadata() {
    return {
      sourceId: this.sourceId,
      name: this.name,
      feedType: this.feedType,
      licenseType: this.licenseType,
      commercialAllowed: this.commercialAllowed,
      attributionRequired: this.attributionRequired,
      attributionText: this.attributionText,
      requiresApiKey: this.requiresApiKey,
      apiKeyEnvVar: this.apiKeyEnvVar,
      active: true
    };
  }

  /**
   * Safe static URL parser.
   * Day 3 Safeguard 8: NEVER makes outbound HTTP requests or DNS queries to destination suspect URLs.
   * Pure string/URI parsing only.
   * @param {string} rawUrl
   * @returns {{ valid: boolean, parsedUrl?: URL, error?: string }}
   */
  static safeParseTargetUrl(rawUrl) {
    if (!rawUrl || typeof rawUrl !== 'string') {
      return { valid: false, error: 'Empty or invalid URL string' };
    }

    const trimmed = rawUrl.trim();

    // Block local loopback and dangerous pseudo-schemes in threat feeds
    if (/^(file|javascript|data|vbscript|about):/i.test(trimmed)) {
      return { valid: false, error: 'Dangerous or local URI scheme rejected' };
    }

    try {
      const url = new URL(trimmed);
      if (!['http:', 'https:'].includes(url.protocol.toLowerCase())) {
        return { valid: false, error: 'Unsupported URL protocol' };
      }
      return { valid: true, parsedUrl: url };
    } catch (err) {
      return { valid: false, error: `URL parsing failed: ${err.message}` };
    }
  }

  /**
   * Abstract parse method to be implemented by feed subclasses.
   * @param {any} rawData
   * @returns {Promise<Array<Record<string, any>>> | Array<Record<string, any>>}
   */
  async parse(rawData) {
    throw new Error('parse() must be implemented by subclass adapter.');
  }
}


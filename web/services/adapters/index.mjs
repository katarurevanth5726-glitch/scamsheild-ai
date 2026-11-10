/**
 * ScamShield AI - Threat Feed Adapters Index
 * Standardized registry for all external intelligence feed adapters.
 */

export { BaseFeedAdapter, LicensingError, SafetyError } from './base.adapter.mjs';
export { UrlhausAdapter } from './urlhaus.adapter.mjs';
export { PhishTankAdapter } from './phishtank.adapter.mjs';
export { OpenPhishAdapter } from './openphish.adapter.mjs';
export { I4cAdapter } from './i4c.adapter.mjs';
export { CertInAdapter } from './certin.adapter.mjs';
export { PhishuntAdapter } from './phishunt.adapter.mjs';
export { PhishingDatabaseAdapter } from './phishing-database.adapter.mjs';
export { SpamhausDropAdapter } from './spamhaus-drop.adapter.mjs';
export { TweetFeedAdapter } from './tweetfeed.adapter.mjs';
export { ThreatFoxAdapter } from './threatfox.adapter.mjs';


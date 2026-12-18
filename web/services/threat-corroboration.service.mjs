/**
 * ScamShield AI - Multi-Source Threat Corroboration Engine
 * 
 * Evaluates independent corroboration across disparate threat intelligence feeds:
 * 1. Distinguishes truly independent sources from syndicated/downstream reposts.
 * 2. Identifies upstream parent feeds (e.g., TweetFeed reposting URLhaus).
 * 3. Builds an auditable corroboration evidence chain.
 * 4. Resolves conflicting evidence between sources.
 */

export const KNOWN_SYNDICATION_RELATIONSHIPS = Object.freeze({
  tweetfeed: ['urlhaus', 'threatfox', 'phishunt', 'openphish'],
  phishing_database: ['openphish', 'phishtank'],
  community_aggregate: ['i4c', 'citizen']
});

/**
 * Analyzes the sources reporting an indicator and separates independent primary sources
 * from syndicated or downstream re-posts.
 * 
 * @param {Array<{ source: string, sourceRef?: string, confidence?: number, lastSeen?: Date, verified?: boolean }>} sources
 * @returns {{
 *   independentSources: Array<string>,
 *   syndicatedSources: Array<{ source: string, upstream: string }>,
 *   independentCount: number,
 *   isCorroborated: boolean,
 *   hasConflictingReports: boolean,
 *   corroborationChain: Array<Record<string, any>>
 * }}
 */
export function evaluateCorroboration(sources = []) {
  if (!Array.isArray(sources) || sources.length === 0) {
    return {
      independentSources: [],
      syndicatedSources: [],
      independentCount: 0,
      isCorroborated: false,
      hasConflictingReports: false,
      corroborationChain: []
    };
  }

  const seenRoots = new Set();
  const independentSources = [];
  const syndicatedSources = [];
  const corroborationChain = [];

  let highestConfidence = 0;
  let lowestConfidence = 1.0;

  for (const s of sources) {
    const rawSource = String(s.source || '').toLowerCase().trim();
    if (!rawSource) continue;

    const sourceRef = String(s.sourceRef || '').toLowerCase();
    const confidence = typeof s.confidence === 'number' ? s.confidence : 0.5;

    highestConfidence = Math.max(highestConfidence, confidence);
    lowestConfidence = Math.min(lowestConfidence, confidence);

    // Check if this source explicitly references or syndicates another known feed
    let detectedUpstream = null;
    const knownUpstreams = KNOWN_SYNDICATION_RELATIONSHIPS[rawSource] || [];

    for (const upstream of knownUpstreams) {
      if (sourceRef.includes(upstream)) {
        detectedUpstream = upstream;
        break;
      }
    }

    if (detectedUpstream) {
      syndicatedSources.push({
        source: rawSource,
        upstream: detectedUpstream,
        ref: s.sourceRef
      });
      corroborationChain.push({
        source: rawSource,
        isIndependent: false,
        syndicatedFrom: detectedUpstream,
        confidence,
        timestamp: s.lastSeen || new Date()
      });
      // Ensure the upstream is marked as root
      seenRoots.add(detectedUpstream);
    } else {
      // Primary independent observation
      if (!seenRoots.has(rawSource)) {
        seenRoots.add(rawSource);
        independentSources.push(rawSource);
        corroborationChain.push({
          source: rawSource,
          isIndependent: true,
          confidence,
          timestamp: s.lastSeen || new Date()
        });
      } else {
        // Repeated observation from the same root
        corroborationChain.push({
          source: rawSource,
          isIndependent: false,
          reason: 'Duplicate observation from same root provider',
          confidence,
          timestamp: s.lastSeen || new Date()
        });
      }
    }
  }

  const independentCount = independentSources.length;
  const isCorroborated = independentCount >= 2;

  // Conflicting evidence: significant divergence in confidence scores (e.g. 0.9 vs 0.2)
  const hasConflictingReports = sources.length >= 2 && (highestConfidence - lowestConfidence) >= 0.50;

  return {
    independentSources,
    syndicatedSources,
    independentCount,
    isCorroborated,
    hasConflictingReports,
    corroborationChain
  };
}


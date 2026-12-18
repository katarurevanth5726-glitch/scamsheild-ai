import { AnalysisResult, SampleScanItem, ScanType } from '../types';

export interface AnalyzePayload {
  type: ScanType;
  content?: string;
  imageBase64?: string;
  imageMimeType?: string;
  metadata?: Record<string, string>;
}

export interface HealthStatus {
  status: string;
  timestamp: number;
  service: string;
  geminiConfigured: boolean;
  model: string;
  info: string;
}

export class ApiService {
  public static readonly PRODUCTION_API_BASE = 'https://scamsheild-ai-jhga.onrender.com';
  private baseUrl = (typeof window !== 'undefined' && window.location && (window.location.protocol === 'http:' || window.location.protocol === 'https:') && window.location.origin && window.location.origin !== 'null') ? `${window.location.origin.replace(/\/+$/, '')}/api` : `${ApiService.PRODUCTION_API_BASE}/api`;

  public async checkHealth(): Promise<HealthStatus> {
    try {
      let res = await fetch(`${this.baseUrl}/health`, {
        signal: typeof AbortSignal !== 'undefined' && typeof AbortSignal.timeout === 'function'
          ? AbortSignal.timeout(6000)
          : undefined,
      });
      if (res.status === 404) {
        res = await fetch(`${this.baseUrl}/status`, {
          signal: typeof AbortSignal !== 'undefined' && typeof AbortSignal.timeout === 'function'
            ? AbortSignal.timeout(6000)
            : undefined,
        });
      }
      if (!res.ok) {
        throw new Error(`Health check returned status ${res.status}`);
      }
      const data = await res.json();
      const configured = Boolean(data.geminiConfigured ?? data.aiConfigured);
      return {
        status: data.status || (data.backendOnline === false ? 'error' : 'ok'),
        timestamp: data.timestamp || Date.now(),
        service: data.service || 'ScamShield AI Analysis Engine',
        geminiConfigured: configured,
        model: data.model || 'unknown',
        info: data.info || (configured ? 'Gemini AI engine is configured and ready.' : 'Running in local rules mode (Gemini API key not configured).'),
      };
    } catch (err: any) {
      return {
        status: 'error',
        timestamp: Date.now(),
        service: 'ScamShield AI Analysis Engine',
        geminiConfigured: false,
        model: 'unknown',
        info: err?.message || 'Server is not reachable',
      };
    }
  }

  public async getSamples(): Promise<SampleScanItem[]> {
    try {
      const res = await fetch(`${this.baseUrl}/samples`);
      if (!res.ok) {
        throw new Error(`Failed to fetch samples: ${res.statusText}`);
      }
      const data = await res.json();
      return data.samples || [];
    } catch (err) {
      console.warn('Using local fallback samples due to network:', err);
      return [];
    }
  }

  public async analyze(payload: AnalyzePayload): Promise<AnalysisResult> {
    if (!navigator.onLine) {
      throw new Error('You are currently offline. AI scam risk analysis requires an active internet connection.');
    }

    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 45000);

    try {
      const res = await fetch(`${this.baseUrl}/analyze`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(payload),
        signal: controller.signal,
      });

      clearTimeout(timeoutId);

      const data = await res.json().catch(() => ({}));

      if (!res.ok) {
        if (res.status === 503 && data.configured === false) {
          throw new Error(
            data.message ||
              'Gemini API key is not configured on the server. Please add your GEMINI_API_KEY to web/.env to run live AI scans.'
          );
        }
        if (res.status === 429) {
          throw new Error('AI rate limit reached. Please wait a moment and try again.');
        }
        throw new Error(data.message || data.error || `Server returned error (${res.status})`);
      }

      if (data?.success && data?.result) {
        return data.result as AnalysisResult;
      }

      if (data && typeof data === 'object' && typeof data.riskLevel === 'string' && typeof data.scanType === 'string') {
        const levelMap: Record<string, AnalysisResult['riskLevel']> = {
          HIGH_RISK: 'High risk',
          SUSPICIOUS: 'Suspicious',
          LOW: 'Low risk',
          SAFE: 'Low risk',
          UNABLE: 'Unable to assess',
        };
        return {
          id: data.id || `scan_${Date.now()}`,
          scanType: data.scanType,
          inputPreview: data.inputPreview || '',
          riskLevel: levelMap[data.riskLevel] || data.riskLevel,
          riskScore: data.riskScore ?? null,
          scoreMax: data.scoreMax || 5,
          scoringVersion: data.scoringVersion || 'rubric-v1',
          whatWasDetected: data.explanation || '',
          specificWarningSigns: Array.isArray(data.signals) ? data.signals : [],
          recommendedNextSteps: Array.isArray(data.recommendations) ? data.recommendations : [],
          evidenceAssessment: data.scoreReason || data.notice || '',
          technicalSignals: data.technicalDetails || {},
          analysisEngine: data.analysisEngine || 'ScamShield Engine',
          timestamp: data.timestamp ? new Date(data.timestamp).getTime() : Date.now(),
        } as AnalysisResult;
      }

      throw new Error('Invalid analysis response received from server.');
    } catch (err: any) {
      clearTimeout(timeoutId);
      if (err.name === 'AbortError') {
        throw new Error('Analysis timed out. The server took longer than 45 seconds to respond. Please retry.');
      }
      throw err;
    }
  }
}

export const apiService = new ApiService();

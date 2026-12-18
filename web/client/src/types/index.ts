export type ScanType = 'URL' | 'MESSAGE' | 'IMAGE' | 'QR_CODE' | 'PAYMENT';

export type RiskLevel = 'Low risk' | 'Suspicious' | 'High risk' | 'Unable to assess';

export type SignalSeverity = 'CRITICAL' | 'WARNING' | 'INFO';

export interface ThreatSignal {
  title: string;
  description: string;
  severity: SignalSeverity;
}

export interface AnalysisResult {
  id: string;
  scanType: ScanType;
  inputPreview: string;
  fullInput?: string;
  hasImage?: boolean;
  imagePreviewUrl?: string;
  isDemo?: boolean;
  riskLevel: RiskLevel;
  riskScore: number | null;
  scoreMax?: number;
  scoringVersion?: string;
  whatWasDetected: string;
  specificWarningSigns: ThreatSignal[];
  recommendedNextSteps: string[];
  evidenceAssessment: string;
  technicalSignals?: Record<string, string>;
  analysisEngine: string;
  timestamp: number;
}

export interface SampleScanItem {
  id: string;
  title: string;
  description: string;
  type: ScanType;
  content: string;
  riskCategory: 'Low risk' | 'Suspicious' | 'High risk' | 'Unable to assess';
  metadata?: Record<string, string>;
}

export type SupportedLanguage = 'en' | 'hi' | 'te';

export type NavigationTab = 'home' | 'scan' | 'history' | 'safety' | 'settings';

export type ThemeMode = 'light' | 'dark' | 'system';

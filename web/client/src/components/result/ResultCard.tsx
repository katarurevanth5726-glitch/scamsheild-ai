import React, { useState, useEffect } from 'react';
import {
  Copy,
  Check,
  Volume2,
  VolumeX,
  RotateCcw,
  Trash2,
  Bookmark,
  BookmarkCheck,
  ChevronDown,
  ChevronUp,
  Cpu,
  Info,
  Lock,
  Sparkles,
  ShieldCheck,
  AlertTriangle,
} from 'lucide-react';
import { AnalysisResult, SignalSeverity } from '../../types';
import { RiskBadge } from './RiskBadge';
import { TranslationDictionary } from '../../i18n/translations';

interface ResultCardProps {
  result: AnalysisResult;
  onReset: () => void;
  onDelete?: (id: string) => void;
  onSave?: (result: AnalysisResult) => void;
  isSaved?: boolean;
  t: TranslationDictionary;
}

export const ResultCard: React.FC<ResultCardProps> = ({
  result,
  onReset,
  onDelete,
  onSave,
  isSaved = false,
  t,
}) => {
  const [copied, setCopied] = useState(false);
  const [isSpeaking, setIsSpeaking] = useState(false);
  const [showTechnical, setShowTechnical] = useState(false);
  const [savedLocally, setSavedLocally] = useState(isSaved);

  const isDemoScan = Boolean(
    result.isDemo ||
      result.id.startsWith('demo-') ||
      result.id.startsWith('sample-') ||
      result.analysisEngine.includes('Demo')
  );

  useEffect(() => {
    setSavedLocally(isSaved);
  }, [isSaved]);

  useEffect(() => {
    return () => {
      if ('speechSynthesis' in window) {
        window.speechSynthesis.cancel();
      }
    };
  }, []);

  const getGlowClass = (level: string) => {
    switch (level) {
      case 'High risk':
        return 'risk-glow-high';
      case 'Suspicious':
        return 'risk-glow-suspicious';
      case 'Low risk':
        return 'risk-glow-safe';
      default:
        return 'risk-glow-unknown';
    }
  };

  const getSeverityBadge = (severity: SignalSeverity) => {
    switch (severity) {
      case 'CRITICAL':
        return 'bg-rose-500/15 text-rose-700 dark:text-rose-400 border-rose-500/30';
      case 'WARNING':
        return 'bg-amber-500/15 text-amber-700 dark:text-amber-400 border-amber-500/30';
      case 'INFO':
        return 'bg-blue-500/15 text-blue-700 dark:text-blue-400 border-blue-500/30';
    }
  };

  const isUnable = result.riskLevel === 'Unable to assess' || result.riskScore === null || result.riskScore === undefined;
  const isRubric = result.scoringVersion === 'rubric-v1' || result.scoreMax === 5 || (typeof result.riskScore === 'number' && result.riskScore <= 5);
  const scoreMax = isRubric ? 5 : 100;
  const scoreText = isUnable ? 'Unable' : `${result.riskScore}/${scoreMax}`;
  const gaugePercent = isUnable || typeof result.riskScore !== 'number'
    ? 0
    : Math.max(5, Math.min(100, Math.round((result.riskScore / scoreMax) * 100)));

  const handleCopy = () => {
    const reportText = `[SCAMSHIELD AI THREAT REPORT]
${isDemoScan ? '*** Demo — not live AI analysis ***\n' : ''}Scan Type: ${result.scanType}
Risk Level: ${result.riskLevel} (Threat Rubric: ${scoreText})
Detected Summary: ${result.whatWasDetected}

Specific Warning Signs:
${result.specificWarningSigns.map((s) => `- [${s.severity}] ${s.title}: ${s.description}`).join('\n')}

Recommended Safety Steps:
${result.recommendedNextSteps.map((s, idx) => `${idx + 1}. ${s}`).join('\n')}

Evidence Assessment:
${result.evidenceAssessment}

Engine: ${result.analysisEngine}
Timestamp: ${new Date(result.timestamp).toLocaleString()}
Notice: ScamShield AI analysis is advisory and does not replace professional security verification.`;

    navigator.clipboard.writeText(reportText).then(() => {
      setCopied(true);
      setTimeout(() => setCopied(false), 2500);
    });
  };

  const handleSpeechToggle = () => {
    if (!('speechSynthesis' in window)) {
      alert('Text-to-speech audio is not supported in your current browser.');
      return;
    }

    if (isSpeaking) {
      window.speechSynthesis.cancel();
      setIsSpeaking(false);
    } else {
      window.speechSynthesis.cancel();
      const demoPrefix = isDemoScan ? 'Demo sample result. ' : '';
      const narrative = `${demoPrefix}ScamShield AI assessment. Risk level is ${result.riskLevel}. What was detected: ${result.whatWasDetected}. Key safety recommendation: ${result.recommendedNextSteps[0] || 'Verify independently.'}`;
      const utterance = new SpeechSynthesisUtterance(narrative);
      utterance.rate = 1.0;
      utterance.onend = () => setIsSpeaking(false);
      utterance.onerror = () => setIsSpeaking(false);
      setIsSpeaking(true);
      window.speechSynthesis.speak(utterance);
    }
  };

  const handleSaveToggle = () => {
    if (onSave && !savedLocally) {
      onSave(result);
      setSavedLocally(true);
    }
  };

  return (
    <div
      className={`glass-card rounded-3xl p-5 sm:p-7 border-2 transition-all animate-slide-up ${getGlowClass(
        result.riskLevel
      )}`}
    >
      {/* 0. Demo Banner (Correction #2: Clearly label all prewritten sample results) */}
      {isDemoScan && (
        <div className="mb-4 p-3 rounded-2xl bg-amber-500/15 border border-amber-500/30 text-amber-800 dark:text-amber-200 text-xs sm:text-sm font-semibold flex items-center space-x-2.5 animate-fade-in">
          <Sparkles className="w-4 h-4 text-amber-600 dark:text-amber-400 flex-shrink-0" />
          <div className="flex-1">
            <span className="font-extrabold tracking-wide uppercase mr-1">Demo — not live AI analysis:</span>
            <span>This is an offline bundled threat scenario demonstrating analysis capabilities.</span>
          </div>
        </div>
      )}

      {/* 1. Header: Risk Badge & Score Meter */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-5 border-b border-slate-200 dark:border-dark-border">
        <div>
          <div className="flex items-center space-x-2 text-xs font-semibold text-slate-500 dark:text-slate-400 mb-1.5 uppercase tracking-wider">
            <Cpu className="w-3.5 h-3.5 text-brand-500" />
            <span>{result.analysisEngine}</span>
            <span>•</span>
            <span>{result.scanType}</span>
          </div>

          <div className="flex items-center space-x-3">
            <RiskBadge level={result.riskLevel} size="lg" />
            <span className="text-xs text-slate-500 dark:text-slate-400 font-medium">
              {new Date(result.timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
            </span>
          </div>
        </div>

        {/* Threat Gauge Meter */}
        <div className="flex items-center space-x-3 bg-slate-100 dark:bg-dark-surface px-3.5 py-2 rounded-xl border border-slate-200 dark:border-dark-border self-start sm:self-auto">
          <div className="text-right">
            <div className="text-[10px] uppercase font-bold text-slate-500 dark:text-slate-400 tracking-wider">
              {t.riskScoreLabel}
            </div>
            <div className="text-lg font-black text-slate-800 dark:text-white leading-tight">
              {isUnable ? (
                <span>Unable</span>
              ) : (
                <>
                  {result.riskScore}
                  <span className="text-xs font-normal text-slate-400">/{scoreMax}</span>
                </>
              )}
            </div>
          </div>
          <div className="w-12 h-2.5 bg-slate-200 dark:bg-slate-700 rounded-full overflow-hidden">
            <div
              className={`h-full transition-all duration-500 ${
                isUnable
                  ? 'bg-slate-400'
                  : result.riskLevel === 'High risk'
                  ? 'bg-rose-500'
                  : result.riskLevel === 'Suspicious'
                  ? 'bg-amber-500'
                  : 'bg-emerald-500'
              }`}
              style={{ width: `${gaugePercent}%` }}
            />
          </div>
        </div>
      </div>

      {/* Input Preview (Passive Plaintext, Never Clickable to prevent accidental navigation) */}
      <div className="mt-4 p-3 rounded-xl bg-slate-50 dark:bg-dark-surface/60 border border-slate-200/80 dark:border-dark-border/60 text-xs text-slate-600 dark:text-slate-300 break-all font-mono">
        <span className="font-semibold text-slate-800 dark:text-slate-200 font-sans mr-1">
          Analyzed Input:
        </span>
        {result.inputPreview}
      </div>

      {/* 2. What Was Detected */}
      <div className="mt-5">
        <h2 className="text-xs font-bold uppercase tracking-wider text-slate-500 dark:text-slate-400 mb-1.5 flex items-center">
          <Info className="w-3.5 h-3.5 mr-1.5 text-brand-500" />
          {t.whatWasDetectedLabel}
        </h2>
        <div className="p-3.5 rounded-xl bg-slate-100/70 dark:bg-dark-surface/80 border border-slate-200/70 dark:border-dark-border/70 text-sm font-medium text-slate-800 dark:text-slate-100 leading-relaxed">
          {result.whatWasDetected}
        </div>
      </div>

      {/* 3. Specific Warning Signs */}
      {result.specificWarningSigns && result.specificWarningSigns.length > 0 && (
        <div className="mt-5">
          <h2 className="text-xs font-bold uppercase tracking-wider text-slate-500 dark:text-slate-400 mb-2 flex items-center">
            <AlertTriangle className="w-3.5 h-3.5 mr-1.5 text-amber-500" />
            {t.warningSignsLabel} ({result.specificWarningSigns.length})
          </h2>
          <div className="space-y-2.5">
            {result.specificWarningSigns.map((sig, idx) => (
              <div
                key={idx}
                className="p-3 rounded-xl bg-slate-50 dark:bg-dark-surface/40 border border-slate-200 dark:border-dark-border flex items-start space-x-3"
              >
                <span
                  className={`mt-0.5 px-2 py-0.5 rounded text-[10px] font-extrabold tracking-wide border ${getSeverityBadge(
                    sig.severity
                  )}`}
                >
                  {sig.severity}
                </span>
                <div className="flex-1 min-w-0">
                  <div className="text-xs sm:text-sm font-semibold text-slate-900 dark:text-white">
                    {sig.title}
                  </div>
                  <div className="text-xs text-slate-600 dark:text-slate-300 mt-0.5 leading-normal">
                    {sig.description}
                  </div>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* 4. Recommended Next Steps */}
      {result.recommendedNextSteps && result.recommendedNextSteps.length > 0 && (
        <div className="mt-5">
          <h2 className="text-xs font-bold uppercase tracking-wider text-slate-500 dark:text-slate-400 mb-2 flex items-center">
            <ShieldCheck className="w-3.5 h-3.5 mr-1.5 text-emerald-500" />
            {t.recommendedStepsLabel}
          </h2>
          <div className="space-y-2">
            {result.recommendedNextSteps.map((step, idx) => (
              <div
                key={idx}
                className="flex items-start space-x-2.5 text-xs sm:text-sm text-slate-700 dark:text-slate-200"
              >
                <div className="flex items-center justify-center w-5 h-5 rounded-full bg-brand-100 dark:bg-brand-900 text-brand-700 dark:text-brand-300 font-bold text-[11px] flex-shrink-0 mt-0.5">
                  {idx + 1}
                </div>
                <div className="leading-snug pt-0.5">{step}</div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* 5. Evidence & Clarity Assessment */}
      <div className="mt-4 p-3 rounded-xl bg-slate-50/70 dark:bg-dark-surface/30 border border-slate-200/50 dark:border-dark-border/50 text-xs text-slate-500 dark:text-slate-400">
        <span className="font-semibold text-slate-700 dark:text-slate-300 mr-1">
          {t.evidenceAssessmentLabel}:
        </span>
        {result.evidenceAssessment}
      </div>

      {/* 6. Technical Signals (Collapsible, real verified signals only) */}
      {result.technicalSignals && Object.keys(result.technicalSignals).length > 0 && (
        <div className="mt-4 pt-3 border-t border-slate-200/70 dark:border-dark-border/70">
          <button
            onClick={() => setShowTechnical(!showTechnical)}
            className="flex items-center justify-between w-full text-xs font-bold text-slate-500 dark:text-slate-400 hover:text-slate-800 dark:hover:text-white transition-colors py-1"
          >
            <span className="flex items-center">
              <Cpu className="w-3.5 h-3.5 mr-1.5" />
              {t.technicalTelemetryLabel} ({Object.keys(result.technicalSignals).length})
            </span>
            {showTechnical ? <ChevronUp className="w-4 h-4" /> : <ChevronDown className="w-4 h-4" />}
          </button>

          {showTechnical && (
            <div className="mt-2 grid grid-cols-1 sm:grid-cols-2 gap-2 text-xs font-mono bg-slate-100 dark:bg-dark-surface p-3 rounded-xl border border-slate-200 dark:border-dark-border">
              {Object.entries(result.technicalSignals).map(([k, v]) => (
                <div
                  key={k}
                  className="p-2 rounded-lg bg-white dark:bg-dark-card border border-slate-200/60 dark:border-dark-border/60"
                >
                  <span className="text-slate-400 dark:text-slate-500 block text-[10px] uppercase font-sans font-bold mb-0.5">
                    {k}
                  </span>
                  <span className="text-slate-800 dark:text-slate-200 font-semibold break-all">
                    {String(v)}
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Safety Notice & Disclaimer */}
      <div className="mt-5 p-3 rounded-xl bg-amber-500/10 border border-amber-500/20 text-xs text-amber-800 dark:text-amber-300 leading-relaxed flex items-start space-x-2">
        <Lock className="w-4 h-4 flex-shrink-0 mt-0.5 text-amber-600 dark:text-amber-400" />
        <span>{t.safetyNoticeDisclaimer}</span>
      </div>

      {/* 7. Action Buttons Toolbar */}
      <div className="mt-6 pt-4 border-t border-slate-200 dark:border-dark-border flex flex-wrap items-center justify-between gap-2.5">
        <div className="flex items-center space-x-2">
          {/* Copy Report */}
          <button
            onClick={handleCopy}
            className="flex items-center space-x-1.5 px-3 py-2 rounded-xl text-xs font-semibold bg-slate-100 hover:bg-slate-200 dark:bg-dark-surface dark:hover:bg-dark-card text-slate-700 dark:text-slate-200 border border-slate-200 dark:border-dark-border transition-all"
            aria-label="Copy Report"
          >
            {copied ? <Check className="w-3.5 h-3.5 text-emerald-500" /> : <Copy className="w-3.5 h-3.5" />}
            <span>{copied ? t.btnReportCopied : t.btnCopyReport}</span>
          </button>

          {/* Voice Speech Assistant */}
          <button
            onClick={handleSpeechToggle}
            className={`flex items-center space-x-1.5 px-3 py-2 rounded-xl text-xs font-semibold border transition-all ${
              isSpeaking
                ? 'bg-rose-50 text-rose-700 border-rose-300 dark:bg-rose-950/40 dark:text-rose-300 dark:border-rose-800 animate-pulse'
                : 'bg-slate-100 hover:bg-slate-200 dark:bg-dark-surface dark:hover:bg-dark-card text-slate-700 dark:text-slate-200 border-slate-200 dark:border-dark-border'
            }`}
            aria-label="Speak Explanation"
          >
            {isSpeaking ? <VolumeX className="w-3.5 h-3.5" /> : <Volume2 className="w-3.5 h-3.5 text-brand-500" />}
            <span>{isSpeaking ? t.btnStopAudio : t.btnSpeakExplanation}</span>
          </button>

          {/* Save / Saved Button */}
          {onSave && (
            <button
              onClick={handleSaveToggle}
              disabled={savedLocally}
              className={`flex items-center space-x-1.5 px-3 py-2 rounded-xl text-xs font-semibold border transition-all ${
                savedLocally
                  ? 'bg-emerald-50 text-emerald-700 border-emerald-300 dark:bg-emerald-950/40 dark:text-emerald-300 dark:border-emerald-800 cursor-default'
                  : 'bg-slate-100 hover:bg-slate-200 dark:bg-dark-surface dark:hover:bg-dark-card text-slate-700 dark:text-slate-200 border-slate-200 dark:border-dark-border'
              }`}
            >
              {savedLocally ? (
                <>
                  <BookmarkCheck className="w-3.5 h-3.5 text-emerald-500" />
                  <span>{t.btnSavedToHistory}</span>
                </>
              ) : (
                <>
                  <Bookmark className="w-3.5 h-3.5" />
                  <span>{t.btnSaveToHistory}</span>
                </>
              )}
            </button>
          )}

          {/* Delete Button (if in history view) */}
          {onDelete && (
            <button
              onClick={() => onDelete(result.id)}
              className="p-2 rounded-xl text-xs font-semibold bg-rose-50 hover:bg-rose-100 dark:bg-rose-950/30 text-rose-600 dark:text-rose-400 border border-rose-200 dark:border-rose-900/50 transition-all"
              title={t.btnDeleteScan}
              aria-label={t.btnDeleteScan}
            >
              <Trash2 className="w-3.5 h-3.5" />
            </button>
          )}
        </div>

        {/* Scan Another Button */}
        <button
          onClick={onReset}
          className="flex items-center space-x-1.5 px-4 py-2 rounded-xl text-xs font-bold bg-brand-600 hover:bg-brand-700 text-white shadow-sm shadow-brand-500/20 transition-all active:scale-95"
        >
          <RotateCcw className="w-3.5 h-3.5" />
          <span>{t.btnScanAnother}</span>
        </button>
      </div>
    </div>
  );
};

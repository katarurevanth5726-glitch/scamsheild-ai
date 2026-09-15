import React from 'react';
import {
  Globe,
  MessageSquare,
  Image as ImageIcon,
  QrCode,
  CreditCard,
  ArrowRight,
  Sparkles,
  Zap,
  Lock,
  Clock,
} from 'lucide-react';
import { AnalysisResult, NavigationTab, ScanType } from '../../types';
import { TranslationDictionary } from '../../i18n/translations';
import { RiskBadge } from '../result/RiskBadge';

interface HomeViewProps {
  setActiveTab: (tab: NavigationTab) => void;
  onQuickScan: (type: ScanType) => void;
  history: AnalysisResult[];
  onSelectHistoryItem: (item: AnalysisResult) => void;
  t: TranslationDictionary;
}

export const HomeView: React.FC<HomeViewProps> = ({
  setActiveTab,
  onQuickScan,
  history,
  onSelectHistoryItem,
  t,
}) => {
  // Compute Stats from history
  const totalScans = history.length;
  const highRiskCount = history.filter((h) => h.riskLevel === 'High risk').length;
  const suspiciousCount = history.filter((h) => h.riskLevel === 'Suspicious').length;
  const safeCount = history.filter((h) => h.riskLevel === 'Low risk').length;

  const quickTools = [
    {
      type: 'URL' as ScanType,
      title: t.tabUrl,
      desc: 'Check deceptive URLs & typosquatting',
      icon: Globe,
      color: 'from-blue-500/20 to-cyan-500/20 text-blue-600 dark:text-blue-400 border-blue-200 dark:border-blue-900',
    },
    {
      type: 'MESSAGE' as ScanType,
      title: t.tabMessage,
      desc: 'Analyze urgency & lottery lures',
      icon: MessageSquare,
      color: 'from-purple-500/20 to-pink-500/20 text-purple-600 dark:text-purple-400 border-purple-200 dark:border-purple-900',
    },
    {
      type: 'IMAGE' as ScanType,
      title: t.tabImage,
      desc: 'OCR scan for screenshot alerts',
      icon: ImageIcon,
      color: 'from-emerald-500/20 to-teal-500/20 text-emerald-600 dark:text-emerald-400 border-emerald-200 dark:border-emerald-900',
    },
    {
      type: 'PAYMENT' as ScanType,
      title: t.tabPayment,
      desc: 'Inspect UPI handles & collect traps',
      icon: CreditCard,
      color: 'from-amber-500/20 to-orange-500/20 text-amber-600 dark:text-amber-400 border-amber-200 dark:border-amber-900',
    },
    {
      type: 'QR_CODE' as ScanType,
      title: t.tabQr,
      desc: 'Verify QR destinations & protocols',
      icon: QrCode,
      color: 'from-indigo-500/20 to-blue-500/20 text-indigo-600 dark:text-indigo-400 border-indigo-200 dark:border-indigo-900',
    },
  ];

  return (
    <div className="space-y-8 animate-fade-in">
      
      {/* 1. Hero Banner */}
      <div className="relative rounded-3xl overflow-hidden glass-card p-6 sm:p-10 border border-slate-200 dark:border-dark-border shadow-2xl">
        <div className="absolute top-0 right-0 -mr-16 -mt-16 w-80 h-80 rounded-full bg-brand-500/10 dark:bg-brand-500/15 blur-3xl pointer-events-none" />

        <div className="relative max-w-2xl space-y-4">
          <div className="inline-flex items-center space-x-2 px-3 py-1 rounded-full bg-brand-100/80 dark:bg-brand-950/80 text-brand-700 dark:text-brand-300 border border-brand-200 dark:border-brand-800 text-xs font-semibold">
            <span className="flex h-2 w-2 rounded-full bg-emerald-500 animate-pulse" />
            <span>{t.threatEngineLabel} • {t.liveStatus}</span>
          </div>

          <h1 className="text-2xl sm:text-4xl font-extrabold tracking-tight text-slate-900 dark:text-white leading-tight">
            {t.heroTitle}
          </h1>

          <p className="text-sm sm:text-base text-slate-600 dark:text-slate-300 leading-relaxed">
            {t.heroSubtitle}
          </p>

          <div className="pt-2 flex flex-wrap gap-3">
            <button
              onClick={() => setActiveTab('scan')}
              className="flex items-center space-x-2 px-6 py-3.5 rounded-2xl text-sm font-bold text-white bg-brand-600 hover:bg-brand-500 shadow-lg shadow-brand-500/30 active:scale-95 transition-all"
            >
              <Sparkles className="w-4 h-4" />
              <span>{t.ctaScanNow}</span>
            </button>

            <button
              onClick={() => setActiveTab('safety')}
              className="flex items-center space-x-2 px-5 py-3.5 rounded-2xl text-sm font-semibold bg-slate-100 hover:bg-slate-200 dark:bg-dark-surface dark:hover:bg-dark-card text-slate-700 dark:text-slate-200 border border-slate-200 dark:border-dark-border transition-all"
            >
              <span>{t.navSafety}</span>
              <ArrowRight className="w-4 h-4" />
            </button>
          </div>
        </div>
      </div>

      {/* 2. Live Scan Statistics */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 sm:gap-4">
        <div className="glass-card p-4 rounded-2xl border border-slate-200 dark:border-dark-border">
          <div className="text-[11px] font-bold uppercase tracking-wider text-slate-500 dark:text-slate-400">
            {t.statTotalScans}
          </div>
          <div className="text-2xl sm:text-3xl font-black text-slate-900 dark:text-white mt-1">
            {totalScans}
          </div>
        </div>

        <div className="glass-card p-4 rounded-2xl border border-emerald-500/20 bg-emerald-50/20 dark:bg-emerald-950/10">
          <div className="text-[11px] font-bold uppercase tracking-wider text-emerald-700 dark:text-emerald-400">
            {t.statSafe}
          </div>
          <div className="text-2xl sm:text-3xl font-black text-emerald-600 dark:text-emerald-400 mt-1">
            {safeCount}
          </div>
        </div>

        <div className="glass-card p-4 rounded-2xl border border-amber-500/20 bg-amber-50/20 dark:bg-amber-950/10">
          <div className="text-[11px] font-bold uppercase tracking-wider text-amber-700 dark:text-amber-400">
            {t.statSuspicious}
          </div>
          <div className="text-2xl sm:text-3xl font-black text-amber-600 dark:text-amber-400 mt-1">
            {suspiciousCount}
          </div>
        </div>

        <div className="glass-card p-4 rounded-2xl border border-rose-500/20 bg-rose-50/20 dark:bg-rose-950/10">
          <div className="text-[11px] font-bold uppercase tracking-wider text-rose-700 dark:text-rose-400">
            {t.statHighRisk}
          </div>
          <div className="text-2xl sm:text-3xl font-black text-rose-600 dark:text-rose-400 mt-1">
            {highRiskCount}
          </div>
        </div>
      </div>

      {/* 3. Quick Analyzers Grid */}
      <div>
        <h2 className="text-lg font-bold text-slate-900 dark:text-white mb-3.5 flex items-center">
          <Zap className="w-4 h-4 mr-2 text-brand-500" />
          {t.quickAnalyzersTitle}
        </h2>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3.5">
          {quickTools.map((tool) => {
            const Icon = tool.icon;
            return (
              <button
                key={tool.type}
                onClick={() => onQuickScan(tool.type)}
                className="glass-card p-4 rounded-2xl border border-slate-200 dark:border-dark-border text-left hover:scale-[1.02] active:scale-[0.99] transition-all group flex items-start space-x-3.5"
              >
                <div className={`p-3 rounded-xl bg-gradient-to-br border ${tool.color} flex-shrink-0 group-hover:scale-110 transition-transform`}>
                  <Icon className="w-5 h-5" />
                </div>

                <div className="flex-1 min-w-0">
                  <div className="flex items-center justify-between">
                    <span className="font-bold text-sm text-slate-900 dark:text-white group-hover:text-brand-600 dark:group-hover:text-brand-400 transition-colors">
                      {tool.title}
                    </span>
                    <ArrowRight className="w-4 h-4 text-slate-400 group-hover:text-brand-500 group-hover:translate-x-1 transition-all" />
                  </div>
                  <p className="text-xs text-slate-500 dark:text-slate-400 mt-1 line-clamp-1">
                    {tool.desc}
                  </p>
                </div>
              </button>
            );
          })}
        </div>
      </div>

      {/* 4. Recent Scans (if any) */}
      {history.length > 0 && (
        <div>
          <div className="flex items-center justify-between mb-3.5">
            <h2 className="text-lg font-bold text-slate-900 dark:text-white flex items-center">
              <Clock className="w-4 h-4 mr-2 text-brand-500" />
              {t.recentScansTitle}
            </h2>
            <button
              onClick={() => setActiveTab('history')}
              className="text-xs font-bold text-brand-600 dark:text-brand-400 hover:underline"
            >
              {t.viewAllHistory}
            </button>
          </div>

          <div className="space-y-2.5">
            {history.slice(0, 3).map((item) => (
              <div
                key={item.id}
                onClick={() => onSelectHistoryItem(item)}
                className="glass-card p-3.5 rounded-2xl border border-slate-200 dark:border-dark-border flex items-center justify-between cursor-pointer hover:bg-slate-50 dark:hover:bg-dark-surface/60 transition-all"
              >
                <div className="min-w-0 pr-3">
                  <div className="flex items-center space-x-2 mb-1">
                    <span className="text-[10px] font-bold px-1.5 py-0.2 rounded bg-slate-100 dark:bg-dark-surface text-slate-600 dark:text-slate-300">
                      {item.scanType}
                    </span>
                    <span className="text-xs font-semibold text-slate-900 dark:text-white truncate max-w-xs sm:max-w-md">
                      {item.inputPreview}
                    </span>
                  </div>
                  <p className="text-[11px] text-slate-500 dark:text-slate-400 truncate max-w-sm sm:max-w-xl">
                    {item.whatWasDetected}
                  </p>
                </div>

                <div className="flex items-center space-x-3 flex-shrink-0">
                  <RiskBadge level={item.riskLevel} size="sm" />
                  <ArrowRight className="w-4 h-4 text-slate-400 hidden sm:block" />
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* 5. How It Works Section */}
      <div className="glass-card rounded-3xl p-6 sm:p-8 border border-slate-200 dark:border-dark-border">
        <h2 className="text-base sm:text-lg font-bold text-slate-900 dark:text-white mb-4 flex items-center">
          <Lock className="w-4 h-4 mr-2 text-brand-500" />
          {t.howItWorksTitle}
        </h2>

        <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 text-xs sm:text-sm">
          <div className="p-4 rounded-2xl bg-slate-50 dark:bg-dark-surface/50 border border-slate-200/80 dark:border-dark-border/80">
            <div className="w-7 h-7 rounded-full bg-brand-100 dark:bg-brand-900 text-brand-700 dark:text-brand-300 font-bold flex items-center justify-center mb-2.5">
              1
            </div>
            <p className="font-medium text-slate-700 dark:text-slate-300">{t.howItWorks1}</p>
          </div>

          <div className="p-4 rounded-2xl bg-slate-50 dark:bg-dark-surface/50 border border-slate-200/80 dark:border-dark-border/80">
            <div className="w-7 h-7 rounded-full bg-brand-100 dark:bg-brand-900 text-brand-700 dark:text-brand-300 font-bold flex items-center justify-center mb-2.5">
              2
            </div>
            <p className="font-medium text-slate-700 dark:text-slate-300">{t.howItWorks2}</p>
          </div>

          <div className="p-4 rounded-2xl bg-slate-50 dark:bg-dark-surface/50 border border-slate-200/80 dark:border-dark-border/80">
            <div className="w-7 h-7 rounded-full bg-brand-100 dark:bg-brand-900 text-brand-700 dark:text-brand-300 font-bold flex items-center justify-center mb-2.5">
              3
            </div>
            <p className="font-medium text-slate-700 dark:text-slate-300">{t.howItWorks3}</p>
          </div>
        </div>
      </div>

    </div>
  );
};

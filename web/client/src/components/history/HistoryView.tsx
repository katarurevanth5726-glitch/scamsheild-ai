import React, { useState } from 'react';
import {
  Clock,
  Search,
  Trash2,
  Download,
  AlertTriangle,
  X,
} from 'lucide-react';
import { AnalysisResult, RiskLevel } from '../../types';
import { TranslationDictionary } from '../../i18n/translations';
import { RiskBadge } from '../result/RiskBadge';
import { ResultCard } from '../result/ResultCard';

interface HistoryViewProps {
  history: AnalysisResult[];
  onDeleteScan: (id: string) => void;
  onClearAllHistory: () => void;
  onExportHistory: () => void;
  isHistoryEnabled: boolean;
  t: TranslationDictionary;
}

export const HistoryView: React.FC<HistoryViewProps> = ({
  history,
  onDeleteScan,
  onClearAllHistory,
  onExportHistory,
  isHistoryEnabled,
  t,
}) => {
  const [searchQuery, setSearchQuery] = useState('');
  const [riskFilter, setRiskFilter] = useState<'ALL' | RiskLevel>('ALL');
  const [selectedScan, setSelectedScan] = useState<AnalysisResult | null>(null);
  const [isClearModalOpen, setIsClearModalOpen] = useState(false);

  // Filter items
  const filteredHistory = history.filter((item) => {
    const matchesRisk = riskFilter === 'ALL' || item.riskLevel === riskFilter;
    const query = searchQuery.toLowerCase().trim();
    if (!query) return matchesRisk;

    const matchesQuery =
      item.inputPreview.toLowerCase().includes(query) ||
      item.whatWasDetected.toLowerCase().includes(query) ||
      item.scanType.toLowerCase().includes(query) ||
      (item.fullInput && item.fullInput.toLowerCase().includes(query));

    return matchesRisk && matchesQuery;
  });

  return (
    <div className="space-y-6 animate-fade-in">
      
      {/* 1. Header & Quick Actions */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl sm:text-3xl font-extrabold tracking-tight text-slate-900 dark:text-white flex items-center">
            <Clock className="w-6 h-6 mr-2 text-brand-500" />
            {t.historyTitle}
          </h1>
          <p className="text-xs sm:text-sm text-slate-500 dark:text-slate-400 mt-1">
            {t.historySubtitle}
          </p>
        </div>

        {history.length > 0 && (
          <div className="flex items-center space-x-2 self-start sm:self-auto">
            <button
              onClick={onExportHistory}
              className="flex items-center space-x-1.5 px-3 py-2 rounded-xl text-xs font-semibold bg-slate-100 hover:bg-slate-200 dark:bg-dark-surface dark:hover:bg-dark-card text-slate-700 dark:text-slate-200 border border-slate-200 dark:border-dark-border transition-all"
              title="Download scan history as JSON"
            >
              <Download className="w-3.5 h-3.5" />
              <span>{t.exportJson}</span>
            </button>

            <button
              onClick={() => setIsClearModalOpen(true)}
              className="flex items-center space-x-1.5 px-3 py-2 rounded-xl text-xs font-semibold bg-rose-50 hover:bg-rose-100 dark:bg-rose-950/40 text-rose-600 dark:text-rose-400 border border-rose-200 dark:border-rose-900/50 transition-all"
            >
              <Trash2 className="w-3.5 h-3.5" />
              <span>{t.btnClearAllHistory}</span>
            </button>
          </div>
        )}
      </div>

      {/* History Disabled Notice (if user turned it off in settings) */}
      {!isHistoryEnabled && (
        <div className="p-3.5 rounded-2xl bg-amber-500/10 border border-amber-500/30 text-amber-800 dark:text-amber-300 text-xs flex items-center space-x-2">
          <AlertTriangle className="w-4 h-4 flex-shrink-0" />
          <span>{t.historyTrackingDisabledNotice}</span>
        </div>
      )}

      {/* 2. Search & Filter Bar */}
      {history.length > 0 && (
        <div className="flex flex-col sm:flex-row gap-3">
          {/* Search Input */}
          <div className="relative flex-1">
            <Search className="w-4 h-4 absolute left-3.5 top-1/2 -translate-y-1/2 text-slate-400" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder={t.searchHistoryPlaceholder}
              className="w-full pl-10 pr-4 py-2.5 rounded-xl bg-slate-50 dark:bg-dark-surface border border-slate-200 dark:border-dark-border text-xs sm:text-sm text-slate-900 dark:text-white placeholder-slate-400 focus:outline-none focus:ring-2 focus:ring-brand-500/40"
            />
            {searchQuery && (
              <button
                onClick={() => setSearchQuery('')}
                className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-600 dark:hover:text-slate-200"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            )}
          </div>

          {/* Filter Chips */}
          <div className="flex items-center space-x-1.5 overflow-x-auto pb-1 sm:pb-0 scrollbar-none">
            {(
              [
                { id: 'ALL', label: t.filterAll },
                { id: 'High risk' as RiskLevel, label: t.filterHighRisk },
                { id: 'Suspicious' as RiskLevel, label: t.filterSuspicious },
                { id: 'Low risk' as RiskLevel, label: t.filterLowRisk },
              ] as const
            ).map((filter) => (
              <button
                key={filter.id}
                onClick={() => setRiskFilter(filter.id)}
                className={`px-3 py-2 rounded-xl text-xs font-semibold whitespace-nowrap transition-all ${
                  riskFilter === filter.id
                    ? 'bg-brand-600 text-white shadow-sm'
                    : 'bg-slate-100 hover:bg-slate-200 dark:bg-dark-surface dark:hover:bg-dark-card text-slate-600 dark:text-slate-300'
                }`}
              >
                {filter.label}
              </button>
            ))}
          </div>
        </div>
      )}

      {/* 3. Scan History List */}
      {filteredHistory.length > 0 ? (
        <div className="space-y-3">
          {filteredHistory.map((item) => (
            <div
              key={item.id}
              className="glass-card p-4 rounded-2xl border border-slate-200 dark:border-dark-border flex flex-col sm:flex-row sm:items-center justify-between gap-3 hover:border-brand-500/40 transition-all"
            >
              <div
                className="flex-1 min-w-0 cursor-pointer"
                onClick={() => setSelectedScan(item)}
              >
                <div className="flex items-center space-x-2 mb-1.5">
                  <span className="text-[10px] font-bold px-2 py-0.5 rounded bg-slate-100 dark:bg-dark-surface text-slate-700 dark:text-slate-300 uppercase tracking-wider">
                    {item.scanType}
                  </span>
                  <span className="text-xs text-slate-400">
                    {new Date(item.timestamp).toLocaleString([], {
                      month: 'short',
                      day: 'numeric',
                      hour: '2-digit',
                      minute: '2-digit',
                    })}
                  </span>
                </div>

                <div className="font-semibold text-sm text-slate-900 dark:text-white truncate">
                  {item.inputPreview}
                </div>

                <p className="text-xs text-slate-500 dark:text-slate-400 mt-1 line-clamp-1">
                  {item.whatWasDetected}
                </p>
              </div>

              <div className="flex items-center justify-between sm:justify-end space-x-3 pt-2 sm:pt-0 border-t sm:border-t-0 border-slate-100 dark:border-dark-border/40">
                <RiskBadge level={item.riskLevel} size="sm" />

                <div className="flex items-center space-x-1.5">
                  <button
                    onClick={() => setSelectedScan(item)}
                    className="px-3 py-1.5 rounded-xl text-xs font-semibold bg-brand-50 hover:bg-brand-100 dark:bg-brand-950/60 dark:hover:bg-brand-900 text-brand-600 dark:text-brand-300 transition-colors"
                  >
                    View Report
                  </button>

                  <button
                    onClick={() => onDeleteScan(item.id)}
                    className="p-1.5 rounded-xl text-slate-400 hover:text-rose-500 hover:bg-rose-50 dark:hover:bg-rose-950/30 transition-colors"
                    title={t.btnDeleteScan}
                    aria-label={t.btnDeleteScan}
                  >
                    <Trash2 className="w-4 h-4" />
                  </button>
                </div>
              </div>
            </div>
          ))}
        </div>
      ) : (
        /* Empty State */
        <div className="glass-card rounded-3xl p-10 text-center border border-slate-200 dark:border-dark-border">
          <Clock className="w-12 h-12 mx-auto text-slate-300 dark:text-slate-600 mb-3" />
          <h2 className="text-base font-bold text-slate-800 dark:text-slate-200">
            {t.noHistoryFound}
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-1 max-w-sm mx-auto">
            {t.localStorageNote}
          </p>
        </div>
      )}

      {/* 4. Modal: View Full Scan Report */}
      {selectedScan && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/75 backdrop-blur-sm animate-fade-in overflow-y-auto">
          <div className="relative w-full max-w-2xl my-8">
            <button
              onClick={() => setSelectedScan(null)}
              className="absolute -top-3 -right-3 z-10 p-2 rounded-full bg-slate-900 text-white hover:bg-slate-800 shadow-xl"
              aria-label="Close Report"
            >
              <X className="w-4 h-4" />
            </button>
            <ResultCard
              result={selectedScan}
              onReset={() => setSelectedScan(null)}
              onDelete={(id) => {
                onDeleteScan(id);
                setSelectedScan(null);
              }}
              t={t}
            />
          </div>
        </div>
      )}

      {/* 5. Clear All Confirmation Modal */}
      {isClearModalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/75 backdrop-blur-sm animate-fade-in">
          <div className="w-full max-w-md bg-white dark:bg-dark-card rounded-3xl p-6 shadow-2xl border border-slate-200 dark:border-dark-border space-y-4">
            <div className="w-12 h-12 rounded-2xl bg-rose-100 dark:bg-rose-950/60 text-rose-600 dark:text-rose-400 flex items-center justify-center">
              <Trash2 className="w-6 h-6" />
            </div>

            <h2 className="text-lg font-bold text-slate-900 dark:text-white">
              {t.confirmClearTitle}
            </h2>

            <p className="text-xs sm:text-sm text-slate-600 dark:text-slate-300 leading-relaxed">
              {t.confirmClearMsg}
            </p>

            <div className="flex items-center justify-end space-x-2.5 pt-3">
              <button
                onClick={() => setIsClearModalOpen(false)}
                className="px-4 py-2.5 rounded-xl text-xs font-semibold bg-slate-100 hover:bg-slate-200 dark:bg-dark-surface dark:hover:bg-slate-800 text-slate-700 dark:text-slate-300"
              >
                {t.cancel}
              </button>

              <button
                onClick={() => {
                  onClearAllHistory();
                  setIsClearModalOpen(false);
                }}
                className="px-4 py-2.5 rounded-xl text-xs font-bold bg-rose-600 hover:bg-rose-700 text-white shadow-md shadow-rose-600/30"
              >
                {t.delete}
              </button>
            </div>
          </div>
        </div>
      )}

    </div>
  );
};

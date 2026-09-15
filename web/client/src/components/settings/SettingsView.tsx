import React, { useState } from 'react';
import {
  Settings,
  Globe,
  Sun,
  Moon,
  Laptop,
  Trash2,
  Info,
  Lock,
  Check,
} from 'lucide-react';
import { SupportedLanguage, ThemeMode } from '../../types';
import { TranslationDictionary } from '../../i18n/translations';

interface SettingsViewProps {
  lang: SupportedLanguage;
  setLanguage: (lang: SupportedLanguage) => void;
  theme: ThemeMode;
  setTheme: (theme: ThemeMode) => void;
  isHistoryEnabled: boolean;
  setHistoryEnabled: (enabled: boolean) => void;
  historyCount: number;
  onClearAllHistory: () => void;
  t: TranslationDictionary;
}

export const SettingsView: React.FC<SettingsViewProps> = ({
  lang,
  setLanguage,
  theme,
  setTheme,
  isHistoryEnabled,
  setHistoryEnabled,
  historyCount,
  onClearAllHistory,
  t,
}) => {
  const [clearedNotice, setClearedNotice] = useState(false);

  const handleClearHistory = () => {
    if (window.confirm(t.confirmClearMsg)) {
      onClearAllHistory();
      setClearedNotice(true);
      setTimeout(() => setClearedNotice(false), 3000);
    }
  };

  const languages: { id: SupportedLanguage; label: string; subLabel: string }[] = [
    { id: 'en', label: 'English', subLabel: 'Default' },
    { id: 'hi', label: 'हिन्दी (Hindi)', subLabel: 'National Language' },
    { id: 'te', label: 'తెలుగు (Telugu)', subLabel: 'Regional Language' },
  ];

  const themeOptions: { id: ThemeMode; label: string; icon: any }[] = [
    { id: 'light', label: t.themeLight, icon: Sun },
    { id: 'dark', label: t.themeDark, icon: Moon },
    { id: 'system', label: t.themeSystem, icon: Laptop },
  ];

  return (
    <div className="space-y-6 animate-fade-in max-w-4xl mx-auto">
      
      {/* 1. Header */}
      <div>
        <h1 className="text-2xl sm:text-3xl font-extrabold tracking-tight text-slate-900 dark:text-white flex items-center">
          <Settings className="w-6 h-6 mr-2 text-brand-500" />
          {t.settingsTitle}
        </h1>
        <p className="text-xs sm:text-sm text-slate-500 dark:text-slate-400 mt-1">
          {t.settingsSubtitle}
        </p>
      </div>

      {/* 2. Language Selection Card */}
      <div className="glass-card rounded-3xl p-5 sm:p-6 border border-slate-200 dark:border-dark-border space-y-4">
        <div className="flex items-center space-x-2 text-sm font-bold text-slate-900 dark:text-white">
          <Globe className="w-4 h-4 text-brand-500" />
          <span>{t.languageSectionTitle}</span>
        </div>
        <p className="text-xs text-slate-500 dark:text-slate-400">
          {t.languageSectionDesc}
        </p>

        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 pt-1">
          {languages.map((l) => (
            <button
              key={l.id}
              onClick={() => setLanguage(l.id)}
              className={`p-3.5 rounded-2xl border text-left flex items-center justify-between transition-all ${
                lang === l.id
                  ? 'border-brand-500 bg-brand-50/70 dark:bg-brand-950/40 shadow-sm ring-2 ring-brand-500/20'
                  : 'border-slate-200 dark:border-dark-border hover:bg-slate-50 dark:hover:bg-dark-surface'
              }`}
            >
              <div>
                <div className="font-bold text-xs sm:text-sm text-slate-900 dark:text-white">
                  {l.label}
                </div>
                <div className="text-[11px] text-slate-400 dark:text-slate-500">
                  {l.subLabel}
                </div>
              </div>
              {lang === l.id && <Check className="w-4 h-4 text-brand-600 dark:text-brand-400" />}
            </button>
          ))}
        </div>
      </div>

      {/* 3. Appearance Theme Card */}
      <div className="glass-card rounded-3xl p-5 sm:p-6 border border-slate-200 dark:border-dark-border space-y-4">
        <div className="flex items-center space-x-2 text-sm font-bold text-slate-900 dark:text-white">
          <Sun className="w-4 h-4 text-amber-500" />
          <span>{t.themeSectionTitle}</span>
        </div>
        <p className="text-xs text-slate-500 dark:text-slate-400">
          {t.themeSectionDesc}
        </p>

        <div className="grid grid-cols-3 gap-3 pt-1">
          {themeOptions.map((opt) => {
            const Icon = opt.icon;
            const isSelected = theme === opt.id;
            return (
              <button
                key={opt.id}
                onClick={() => setTheme(opt.id)}
                className={`p-3.5 rounded-2xl border flex flex-col items-center justify-center space-y-2 text-center transition-all ${
                  isSelected
                    ? 'border-brand-500 bg-brand-50/70 dark:bg-brand-950/40 shadow-sm ring-2 ring-brand-500/20'
                    : 'border-slate-200 dark:border-dark-border hover:bg-slate-50 dark:hover:bg-dark-surface'
                }`}
              >
                <Icon className={`w-5 h-5 ${isSelected ? 'text-brand-600 dark:text-brand-400' : 'text-slate-500'}`} />
                <span className="font-bold text-xs text-slate-800 dark:text-slate-200">
                  {opt.label}
                </span>
              </button>
            );
          })}
        </div>
      </div>

      {/* 4. Privacy & Local Storage Controls */}
      <div className="glass-card rounded-3xl p-5 sm:p-6 border border-slate-200 dark:border-dark-border space-y-4">
        <div className="flex items-center space-x-2 text-sm font-bold text-slate-900 dark:text-white">
          <Lock className="w-4 h-4 text-emerald-500" />
          <span>{t.privacySectionTitle}</span>
        </div>

        {/* Toggle Scan History Saving */}
        <div className="flex items-center justify-between p-3.5 rounded-2xl bg-slate-50 dark:bg-dark-surface border border-slate-200/80 dark:border-dark-border/80">
          <div className="pr-4">
            <div className="font-semibold text-xs sm:text-sm text-slate-900 dark:text-white">
              {t.enableHistoryToggle}
            </div>
            <div className="text-[11px] sm:text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              {t.enableHistoryDesc}
            </div>
          </div>

          <label className="relative inline-flex items-center cursor-pointer">
            <input
              type="checkbox"
              checked={isHistoryEnabled}
              onChange={(e) => setHistoryEnabled(e.target.checked)}
              className="sr-only peer"
            />
            <div className="w-11 h-6 bg-slate-200 peer-focus:outline-none rounded-full peer dark:bg-slate-700 peer-checked:after:translate-x-full peer-checked:after:border-white after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-white after:border-slate-300 after:border after:rounded-full after:h-5 after:w-5 after:transition-all dark:border-slate-600 peer-checked:bg-brand-600"></div>
          </label>
        </div>

        {/* Stored records stats & Clear button */}
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pt-2">
          <div className="text-xs text-slate-600 dark:text-slate-300">
            <span className="font-semibold">{t.storedScansCount}:</span> {historyCount} scans
          </div>

          <button
            onClick={handleClearHistory}
            disabled={historyCount === 0}
            className="flex items-center justify-center space-x-1.5 px-4 py-2 rounded-xl text-xs font-semibold bg-rose-50 hover:bg-rose-100 dark:bg-rose-950/40 text-rose-600 dark:text-rose-400 border border-rose-200 dark:border-rose-900/50 transition-all disabled:opacity-50 disabled:cursor-not-allowed self-start sm:self-auto"
          >
            <Trash2 className="w-3.5 h-3.5" />
            <span>{t.btnClearHistoryData}</span>
          </button>
        </div>

        {clearedNotice && (
          <p className="text-xs text-emerald-600 dark:text-emerald-400 font-semibold animate-fade-in">
            ✓ All local scan records have been cleared.
          </p>
        )}
      </div>

      {/* 5. About & Architecture Section */}
      <div className="glass-card rounded-3xl p-5 sm:p-6 border border-slate-200 dark:border-dark-border space-y-3">
        <div className="flex items-center space-x-2 text-sm font-bold text-slate-900 dark:text-white">
          <Info className="w-4 h-4 text-blue-500" />
          <span>{t.aboutSectionTitle}</span>
        </div>

        <div className="text-xs text-slate-600 dark:text-slate-300 space-y-2 leading-relaxed">
          <div className="p-3 rounded-xl bg-slate-50 dark:bg-dark-surface border border-slate-200/80 dark:border-dark-border/80 font-mono text-[11px]">
            <span className="text-brand-600 dark:text-brand-400 font-bold font-sans block mb-1">
              {t.aboutModelLabel}
            </span>
            {t.aboutArchitectureDesc}
          </div>

          <div className="pt-2">
            <span className="font-bold text-slate-800 dark:text-slate-200 block mb-0.5">
              {t.legalDisclaimerTitle}
            </span>
            <p className="text-[11px] text-slate-500 dark:text-slate-400">
              {t.legalDisclaimerDesc}
            </p>
          </div>
        </div>
      </div>

    </div>
  );
};

import React, { useState } from 'react';
import { Navbar } from './components/layout/Navbar';
import { Footer } from './components/layout/Footer';
import { MobileBottomNav } from './components/layout/MobileBottomNav';
import { OfflineBanner } from './components/layout/OfflineBanner';
import { HomeView } from './components/home/HomeView';
import { ScanForm } from './components/scan/ScanForm';
import { ResultCard } from './components/result/ResultCard';
import { HistoryView } from './components/history/HistoryView';
import { SafetyHubView } from './components/safety/SafetyHubView';
import { SettingsView } from './components/settings/SettingsView';

import { useLanguage } from './hooks/useLanguage';
import { useTheme } from './hooks/useTheme';
import { useOffline } from './hooks/useOffline';
import { useScanHistory } from './hooks/useScanHistory';
import { AnalysisResult, NavigationTab, ScanType } from './types';

export const App: React.FC = () => {
  const { lang, setLanguage, t } = useLanguage();
  const { theme, setTheme, isDark, toggleTheme } = useTheme();
  const { isOffline } = useOffline();
  const {
    history,
    isHistoryEnabled,
    setHistoryEnabled,
    addScan,
    deleteScan,
    clearAllHistory,
    exportHistoryAsJson,
    totalCount,
  } = useScanHistory();

  const [activeTab, setActiveTab] = useState<NavigationTab>('home');
  const [currentResult, setCurrentResult] = useState<AnalysisResult | null>(null);
  const [scanInitialType, setScanInitialType] = useState<ScanType>('URL');

  const handleQuickScan = (type: ScanType) => {
    setScanInitialType(type);
    setCurrentResult(null);
    setActiveTab('scan');
  };

  const handleScanComplete = (result: AnalysisResult) => {
    setCurrentResult(result);
    // Persist to history if enabled and not already saved
    if (isHistoryEnabled) {
      addScan(result);
    }
  };

  const handleSelectHistoryItem = (item: AnalysisResult) => {
    setCurrentResult(item);
    setActiveTab('scan');
  };

  const handleResetScan = () => {
    setCurrentResult(null);
  };

  return (
    <div className="flex flex-col min-h-screen bg-slate-50 dark:bg-dark-bg text-slate-900 dark:text-slate-100 transition-colors duration-200">
      {/* 1. Offline Alert Banner */}
      <OfflineBanner isOffline={isOffline} />

      {/* 2. Top Navigation Bar */}
      <Navbar
        activeTab={activeTab}
        setActiveTab={(tab) => {
          setActiveTab(tab);
          if (tab !== 'scan') {
            // Keep current result in state so user can return to it
          }
        }}
        lang={lang}
        setLanguage={setLanguage}
        isDark={isDark}
        toggleTheme={toggleTheme}
        t={t}
        historyCount={totalCount}
      />

      {/* 3. Main Content Viewport */}
      <main className="flex-1 max-w-7xl w-full mx-auto px-4 sm:px-6 lg:px-8 py-6 sm:py-10">
        {activeTab === 'home' && (
          <HomeView
            setActiveTab={setActiveTab}
            onQuickScan={handleQuickScan}
            history={history}
            onSelectHistoryItem={handleSelectHistoryItem}
            t={t}
          />
        )}

        {activeTab === 'scan' && (
          <div className="max-w-3xl mx-auto space-y-6 animate-fade-in">
            {currentResult ? (
              <ResultCard
                result={currentResult}
                onReset={handleResetScan}
                onSave={addScan}
                isSaved={history.some((h) => h.id === currentResult.id)}
                t={t}
              />
            ) : (
              <div>
                <div className="mb-6 text-center sm:text-left">
                  <h1 className="text-2xl sm:text-3xl font-extrabold tracking-tight text-slate-900 dark:text-white">
                    {t.navScan} & Threat Analysis
                  </h1>
                  <p className="text-xs sm:text-sm text-slate-500 dark:text-slate-400 mt-1">
                    Analyze untrusted links, messages, screenshots, QR codes, or UPI payment handles with multi-signal Gemini AI threat analysis.
                  </p>
                </div>
                <ScanForm
                  initialType={scanInitialType}
                  onScanComplete={handleScanComplete}
                  t={t}
                />
              </div>
            )}
          </div>
        )}

        {activeTab === 'history' && (
          <div className="max-w-4xl mx-auto">
            <HistoryView
              history={history}
              onDeleteScan={deleteScan}
              onClearAllHistory={clearAllHistory}
              onExportHistory={exportHistoryAsJson}
              isHistoryEnabled={isHistoryEnabled}
              t={t}
            />
          </div>
        )}

        {activeTab === 'safety' && (
          <div className="max-w-4xl mx-auto">
            <SafetyHubView t={t} />
          </div>
        )}

        {activeTab === 'settings' && (
          <SettingsView
            lang={lang}
            setLanguage={setLanguage}
            theme={theme}
            setTheme={setTheme}
            isHistoryEnabled={isHistoryEnabled}
            setHistoryEnabled={setHistoryEnabled}
            historyCount={totalCount}
            onClearAllHistory={clearAllHistory}
            t={t}
          />
        )}
      </main>

      {/* 4. Desktop / Tablet Footer */}
      <Footer t={t} />

      {/* 5. Mobile Bottom App Bar */}
      <MobileBottomNav
        activeTab={activeTab}
        setActiveTab={setActiveTab}
        t={t}
        historyCount={totalCount}
      />
    </div>
  );
};

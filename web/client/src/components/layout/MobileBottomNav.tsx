import React from 'react';
import { Home, ScanLine, Clock, BookOpen, Settings } from 'lucide-react';
import { NavigationTab } from '../../types';
import { TranslationDictionary } from '../../i18n/translations';

interface MobileBottomNavProps {
  activeTab: NavigationTab;
  setActiveTab: (tab: NavigationTab) => void;
  t: TranslationDictionary;
  historyCount: number;
}

export const MobileBottomNav: React.FC<MobileBottomNavProps> = ({
  activeTab,
  setActiveTab,
  t,
  historyCount,
}) => {
  const tabs = [
    { id: 'home' as NavigationTab, label: t.navHome, icon: Home },
    { id: 'scan' as NavigationTab, label: t.navScan, icon: ScanLine, isPrimary: true },
    { id: 'history' as NavigationTab, label: t.navHistory, icon: Clock, badge: historyCount },
    { id: 'safety' as NavigationTab, label: t.navSafety, icon: BookOpen },
    { id: 'settings' as NavigationTab, label: t.navSettings, icon: Settings },
  ];

  return (
    <nav 
      aria-label="Mobile Navigation"
      className="md:hidden fixed bottom-0 left-0 right-0 z-40 bg-white/95 dark:bg-dark-surface/95 backdrop-blur-lg border-t border-slate-200 dark:border-dark-border px-2 py-1.5 pb-safe"
    >
      <div className="flex items-center justify-around">
        {tabs.map((tab) => {
          const Icon = tab.icon;
          const isActive = activeTab === tab.id;

          if (tab.isPrimary) {
            return (
              <button
                key={tab.id}
                onClick={() => setActiveTab(tab.id)}
                className="relative -top-4 flex flex-col items-center group"
                aria-label={tab.label}
              >
                <div className={`w-12 h-12 rounded-2xl flex items-center justify-center shadow-lg transition-transform group-active:scale-95 ${
                  isActive
                    ? 'bg-brand-600 text-white shadow-brand-500/40 ring-4 ring-white dark:ring-dark-bg'
                    : 'bg-brand-600 text-white shadow-brand-500/30'
                }`}>
                  <Icon className="w-6 h-6 stroke-[2.2]" />
                </div>
                <span className={`text-[10px] font-semibold mt-1 ${
                  isActive ? 'text-brand-600 dark:text-brand-400' : 'text-slate-600 dark:text-slate-400'
                }`}>
                  {tab.label}
                </span>
              </button>
            );
          }

          return (
            <button
              key={tab.id}
              onClick={() => setActiveTab(tab.id)}
              className={`relative flex flex-col items-center justify-center w-14 py-1 rounded-xl transition-colors ${
                isActive
                  ? 'text-brand-600 dark:text-brand-400'
                  : 'text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
              }`}
              aria-label={tab.label}
            >
              <div className="relative">
                <Icon className={`w-5 h-5 ${isActive ? 'stroke-[2.4]' : 'stroke-[1.8]'}`} />
                {tab.badge && tab.badge > 0 ? (
                  <span className="absolute -top-1.5 -right-2.5 px-1 py-0.2 rounded-full text-[9px] font-bold bg-brand-600 text-white min-w-[14px] text-center">
                    {tab.badge > 99 ? '99+' : tab.badge}
                  </span>
                ) : null}
              </div>
              <span className={`text-[10px] mt-1 font-medium truncate max-w-full ${isActive ? 'font-bold' : ''}`}>
                {tab.label}
              </span>
            </button>
          );
        })}
      </div>
    </nav>
  );
};

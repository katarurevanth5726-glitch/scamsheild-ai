import { Shield, EyeOff } from 'lucide-react';
import { TranslationDictionary } from '../../i18n/translations';

interface FooterProps {
  t: TranslationDictionary;
}

export const Footer: React.FC<FooterProps> = ({ t }) => {
  return (
    <footer className="mt-auto border-t border-slate-200 dark:border-dark-border bg-slate-100/70 dark:bg-dark-surface/60 transition-colors pb-20 md:pb-8">
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8">
        
        {/* Privacy & Monitoring Notice Box */}
        <div className="mb-6 p-4 rounded-xl bg-slate-200/60 dark:bg-dark-card/60 border border-slate-300/50 dark:border-dark-border/50 text-xs text-slate-600 dark:text-slate-300 flex items-start space-x-3">
          <EyeOff className="w-5 h-5 text-brand-600 dark:text-brand-400 flex-shrink-0 mt-0.5" />
          <div>
            <span className="font-semibold text-slate-900 dark:text-white">
              {t.limitationNoticeTitle}:
            </span>{' '}
            {t.limitationNoticeDesc}
          </div>
        </div>

        <div className="flex flex-col md:flex-row items-center justify-between gap-4 text-xs text-slate-500 dark:text-slate-400">
          <div className="flex items-center space-x-2">
            <Shield className="w-4 h-4 text-brand-600 dark:text-brand-400" />
            <span className="font-semibold text-slate-800 dark:text-slate-200">{t.appName}</span>
            <span>•</span>
            <span>{t.tagline}</span>
          </div>

          <div className="text-center md:text-right">
            <span>{t.disclaimerShort}</span>
          </div>
        </div>
      </div>
    </footer>
  );
};

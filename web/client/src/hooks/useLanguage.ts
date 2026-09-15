import { useState, useEffect } from 'react';
import { SupportedLanguage } from '../types';
import { translations, TranslationDictionary } from '../i18n/translations';

const LANGUAGE_STORAGE_KEY = 'scamshield_lang';

export function useLanguage() {
  const [lang, setLangState] = useState<SupportedLanguage>(() => {
    const saved = localStorage.getItem(LANGUAGE_STORAGE_KEY);
    if (saved === 'hi' || saved === 'te' || saved === 'en') {
      return saved;
    }
    return 'en';
  });

  const setLanguage = (newLang: SupportedLanguage) => {
    setLangState(newLang);
    localStorage.setItem(LANGUAGE_STORAGE_KEY, newLang);
    document.documentElement.lang = newLang;
  };

  useEffect(() => {
    document.documentElement.lang = lang;
  }, [lang]);

  const t: TranslationDictionary = translations[lang] || translations.en;

  return { lang, setLanguage, t };
}

import { useState, useEffect, useCallback } from 'react';
import { AnalysisResult } from '../types';

const HISTORY_STORAGE_KEY = 'scamshield_scan_history_v1';
const HISTORY_ENABLED_KEY = 'scamshield_history_enabled';

const MAX_HISTORY_ITEMS = 50;

function sanitizeResultForStorage(result: AnalysisResult): AnalysisResult {
  const maskedPreview = (result.inputPreview || '').replace(
    /\b(?:\d[ -]*?){13,19}\b/g,
    (m) => {
      const compact = m.replace(/[ -]/g, '');
      return `${compact.slice(0, 4)} •••• •••• ${compact.slice(-4)}`;
    }
  );
  const { fullInput: _omitFullInput, imagePreviewUrl: _omitImageUrl, ...safeRest } = result;
  return {
    ...safeRest,
    inputPreview: maskedPreview,
  };
}

export function useScanHistory() {
  const [isHistoryEnabled, setIsHistoryEnabledState] = useState<boolean>(() => {
    const saved = localStorage.getItem(HISTORY_ENABLED_KEY);
    return saved !== null ? saved === 'true' : true;
  });

  const [history, setHistory] = useState<AnalysisResult[]>(() => {
    try {
      const saved = localStorage.getItem(HISTORY_STORAGE_KEY);
      return saved ? JSON.parse(saved) : [];
    } catch (e) {
      console.error('Failed to parse scan history from localStorage:', e);
      return [];
    }
  });

  // Save changes to localStorage
  useEffect(() => {
    try {
      localStorage.setItem(HISTORY_STORAGE_KEY, JSON.stringify(history));
    } catch (e) {
      console.error('Failed to persist scan history to localStorage:', e);
    }
  }, [history]);

  const setHistoryEnabled = (enabled: boolean) => {
    setIsHistoryEnabledState(enabled);
    localStorage.setItem(HISTORY_ENABLED_KEY, String(enabled));
  };

  const addScan = useCallback(
    (result: AnalysisResult) => {
      if (!isHistoryEnabled) return;
      const sanitized = sanitizeResultForStorage(result);
      setHistory((prev) => {
        // Avoid duplicate ID
        const filtered = prev.filter((item) => item.id !== sanitized.id);
        return [sanitized, ...filtered].slice(0, MAX_HISTORY_ITEMS);
      });
    },
    [isHistoryEnabled]
  );

  const deleteScan = useCallback((id: string) => {
    setHistory((prev) => prev.filter((item) => item.id !== id));
  }, []);

  const clearAllHistory = useCallback(() => {
    setHistory([]);
    localStorage.removeItem(HISTORY_STORAGE_KEY);
  }, []);

  const exportHistoryAsJson = useCallback(() => {
    const dataStr = 'data:text/json;charset=utf-8,' + encodeURIComponent(JSON.stringify(history, null, 2));
    const downloadAnchor = document.createElement('a');
    downloadAnchor.setAttribute('href', dataStr);
    downloadAnchor.setAttribute('download', `scamshield_history_${new Date().toISOString().slice(0, 10)}.json`);
    document.body.appendChild(downloadAnchor);
    downloadAnchor.click();
    downloadAnchor.remove();
  }, [history]);

  return {
    history,
    isHistoryEnabled,
    setHistoryEnabled,
    addScan,
    deleteScan,
    clearAllHistory,
    exportHistoryAsJson,
    totalCount: history.length,
  };
}

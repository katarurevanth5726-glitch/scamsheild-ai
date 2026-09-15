import React from 'react';
import { Sparkles, ArrowRight } from 'lucide-react';
import { AnalysisResult, SampleScanItem, ScanType } from '../../types';
import { DEMO_SAMPLES, PRESET_DEMO_RESULTS } from '../../data/demoSamples';

interface DemoSelectorProps {
  onSelectSample: (sample: SampleScanItem) => void;
  onLoadDemoResult?: (result: AnalysisResult) => void;
  selectedType: ScanType;
}

export const DemoSelector: React.FC<DemoSelectorProps> = ({
  onSelectSample,
  onLoadDemoResult,
  selectedType,
}) => {
  const matchingPresets = DEMO_SAMPLES.filter((d) => d.type === selectedType);
  const presetsToShow = matchingPresets.length > 0 ? matchingPresets : DEMO_SAMPLES.slice(0, 3);

  const handleDemoClick = (item: SampleScanItem) => {
    // If onLoadDemoResult is provided, load the precomputed demo result directly
    const precomputed = PRESET_DEMO_RESULTS[item.id];
    if (precomputed && onLoadDemoResult) {
      onLoadDemoResult(precomputed);
    } else {
      onSelectSample(item);
    }
  };

  return (
    <div className="mt-5 pt-4 border-t border-slate-200/80 dark:border-dark-border/80">
      <div className="flex items-center justify-between mb-2.5">
        <div className="flex items-center space-x-1.5 text-xs font-bold text-slate-500 dark:text-slate-400">
          <Sparkles className="w-3.5 h-3.5 text-brand-500" />
          <span>Explore Interactive Offline Threat Scenarios (Demo):</span>
        </div>
        <span className="text-[10px] text-amber-600 dark:text-amber-400 font-semibold">
          Offline Ready
        </span>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
        {presetsToShow.map((item) => (
          <button
            key={item.id}
            type="button"
            onClick={() => handleDemoClick(item)}
            className="flex items-start justify-between p-3 rounded-2xl text-left bg-slate-100/80 hover:bg-slate-200/80 dark:bg-dark-surface/60 dark:hover:bg-dark-surface border border-slate-200 dark:border-dark-border transition-all group active:scale-98"
          >
            <div className="min-w-0 pr-2">
              <div className="flex items-center space-x-1.5 mb-1">
                <span
                  className={`w-2 h-2 rounded-full ${
                    item.riskCategory === 'High risk'
                      ? 'bg-rose-500'
                      : item.riskCategory === 'Suspicious'
                      ? 'bg-amber-500'
                      : 'bg-emerald-500'
                  }`}
                />
                <span className="text-xs font-bold text-slate-800 dark:text-slate-200 group-hover:text-brand-600 dark:group-hover:text-brand-400 truncate">
                  {item.title}
                </span>
              </div>
              <p className="text-[11px] text-slate-500 dark:text-slate-400 line-clamp-1">
                {item.description}
              </p>
            </div>

            <div className="flex items-center space-x-1 text-slate-400 group-hover:text-brand-500 flex-shrink-0 mt-1">
              <span className="text-[10px] font-bold hidden sm:inline">Try Demo</span>
              <ArrowRight className="w-3.5 h-3.5 group-hover:translate-x-0.5 transition-all" />
            </div>
          </button>
        ))}
      </div>
    </div>
  );
};

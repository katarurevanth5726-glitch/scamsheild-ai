import { WifiOff } from 'lucide-react';

interface OfflineBannerProps {
  isOffline: boolean;
}

export const OfflineBanner: React.FC<OfflineBannerProps> = ({ isOffline }) => {
  if (!isOffline) return null;

  return (
    <aside 
      aria-label="Offline Alert"
      className="bg-amber-500/15 border-b border-amber-500/30 text-amber-800 dark:text-amber-200 px-4 py-2.5 transition-all animate-fade-in"
    >
      <div className="max-w-7xl mx-auto flex items-center justify-center space-x-2 text-xs sm:text-sm font-medium text-center">
        <WifiOff className="w-4 h-4 text-amber-600 dark:text-amber-400 flex-shrink-0" />
        <span>
          <strong>Offline Mode Active:</strong> App shell and local scan history are available. Live AI analysis requires an active internet connection.
        </span>
      </div>
    </aside>
  );
};

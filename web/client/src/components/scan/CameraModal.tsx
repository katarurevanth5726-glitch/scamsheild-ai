import React, { useRef, useState, useEffect } from 'react';
import { Camera, X, RefreshCw, AlertCircle } from 'lucide-react';
import { TranslationDictionary } from '../../i18n/translations';

interface CameraModalProps {
  isOpen: boolean;
  onClose: () => void;
  onCapture: (base64Data: string, mimeType: string) => void;
  t: TranslationDictionary;
}

export const CameraModal: React.FC<CameraModalProps> = ({
  isOpen,
  onClose,
  onCapture,
  t,
}) => {
  const videoRef = useRef<HTMLVideoElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const streamRef = useRef<MediaStream | null>(null);

  const [facingMode, setFacingMode] = useState<'environment' | 'user'>('environment');
  const [hasMultipleCameras, setHasMultipleCameras] = useState(false);
  const [cameraError, setCameraError] = useState<string | null>(null);
  const [isInitializing, setIsInitializing] = useState(true);

  // Stop camera tracks helper
  const stopTracks = () => {
    if (streamRef.current) {
      streamRef.current.getTracks().forEach((track) => track.stop());
      streamRef.current = null;
    }
  };

  // Start camera stream
  const startCamera = async () => {
    setIsInitializing(true);
    setCameraError(null);
    stopTracks();

    if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
      setCameraError(t.cameraError);
      setIsInitializing(false);
      return;
    }

    try {
      const devices = await navigator.mediaDevices.enumerateDevices();
      const videoInputs = devices.filter((d) => d.kind === 'videoinput');
      setHasMultipleCameras(videoInputs.length > 1);

      const stream = await navigator.mediaDevices.getUserMedia({
        video: {
          facingMode: { ideal: facingMode },
          width: { ideal: 1280 },
          height: { ideal: 720 },
        },
        audio: false,
      });

      streamRef.current = stream;

      if (videoRef.current) {
        videoRef.current.srcObject = stream;
        await videoRef.current.play();
      }
      setIsInitializing(false);
    } catch (err: any) {
      console.error('Camera access error:', err);
      setIsInitializing(false);
      if (err.name === 'NotAllowedError' || err.name === 'PermissionDeniedError') {
        setCameraError(t.cameraPermissionDenied);
      } else {
        setCameraError(t.cameraError);
      }
    }
  };

  useEffect(() => {
    if (isOpen) {
      startCamera();
    } else {
      stopTracks();
    }
    return () => {
      stopTracks();
    };
  }, [isOpen, facingMode]);

  const handleCapture = () => {
    if (!videoRef.current || !canvasRef.current) return;

    const video = videoRef.current;
    const canvas = canvasRef.current;

    canvas.width = video.videoWidth || 640;
    canvas.height = video.videoHeight || 480;

    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    ctx.drawImage(video, 0, 0, canvas.width, canvas.height);

    const base64 = canvas.toDataURL('image/jpeg', 0.88);
    stopTracks();
    onCapture(base64, 'image/jpeg');
    onClose();
  };

  const handleToggleFacingMode = () => {
    setFacingMode((prev) => (prev === 'environment' ? 'user' : 'environment'));
  };

  if (!isOpen) return null;

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm animate-fade-in">
      <div className="relative w-full max-w-lg bg-slate-900 rounded-3xl overflow-hidden shadow-2xl border border-slate-700/80">
        
        {/* Header */}
        <div className="flex items-center justify-between p-4 bg-slate-900/90 border-b border-slate-800">
          <div className="flex items-center space-x-2 text-white font-bold text-sm">
            <Camera className="w-4 h-4 text-brand-400" />
            <span>{t.cameraModalTitle}</span>
          </div>
          <button
            onClick={() => {
              stopTracks();
              onClose();
            }}
            className="p-1.5 rounded-full bg-slate-800 hover:bg-slate-700 text-slate-300 hover:text-white transition-colors"
            aria-label="Close Camera"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Video Viewport / Error State */}
        <div className="relative aspect-[4/3] bg-black flex items-center justify-center overflow-hidden">
          {cameraError ? (
            <div className="p-6 text-center text-rose-300 max-w-sm">
              <AlertCircle className="w-10 h-10 mx-auto mb-3 text-rose-500" />
              <p className="text-xs sm:text-sm font-medium leading-relaxed mb-4">{cameraError}</p>
              <button
                onClick={startCamera}
                className="px-4 py-2 rounded-xl text-xs font-bold bg-slate-800 hover:bg-slate-700 text-white border border-slate-700"
              >
                Retry Camera Access
              </button>
            </div>
          ) : (
            <>
              {isInitializing && (
                <div className="absolute inset-0 flex flex-col items-center justify-center bg-black/70 text-slate-300 text-xs font-medium z-10">
                  <RefreshCw className="w-6 h-6 animate-spin text-brand-400 mb-2" />
                  <span>Starting camera sensor...</span>
                </div>
              )}
              <video
                ref={videoRef}
                playsInline
                muted
                className="w-full h-full object-cover"
              />
              {/* Aiming Reticle Overlay */}
              <div className="absolute inset-8 border-2 border-brand-400/40 rounded-2xl pointer-events-none flex items-center justify-center">
                <div className="w-4 h-4 border-t-2 border-l-2 border-brand-400 absolute top-2 left-2" />
                <div className="w-4 h-4 border-t-2 border-r-2 border-brand-400 absolute top-2 right-2" />
                <div className="w-4 h-4 border-b-2 border-l-2 border-brand-400 absolute bottom-2 left-2" />
                <div className="w-4 h-4 border-b-2 border-r-2 border-brand-400 absolute bottom-2 right-2" />
              </div>
            </>
          )}

          <canvas ref={canvasRef} className="hidden" />
        </div>

        {/* Controls Footer */}
        <div className="p-5 bg-slate-900/90 border-t border-slate-800 flex items-center justify-between">
          {hasMultipleCameras && !cameraError ? (
            <button
              onClick={handleToggleFacingMode}
              className="p-3 rounded-2xl bg-slate-800 hover:bg-slate-700 text-slate-300 transition-colors"
              title={t.switchCamera}
              aria-label={t.switchCamera}
            >
              <RefreshCw className="w-5 h-5" />
            </button>
          ) : (
            <div className="w-11" />
          )}

          {/* Shutter Button */}
          {!cameraError && (
            <button
              onClick={handleCapture}
              disabled={isInitializing}
              className="flex items-center justify-center w-16 h-16 rounded-full bg-white text-slate-900 shadow-lg shadow-white/20 hover:scale-105 active:scale-95 transition-all disabled:opacity-50"
              aria-label={t.takeSnapshot}
            >
              <div className="w-13 h-13 rounded-full border-2 border-slate-900 flex items-center justify-center">
                <div className="w-10 h-10 rounded-full bg-brand-600" />
              </div>
            </button>
          )}

          <button
            onClick={() => {
              stopTracks();
              onClose();
            }}
            className="text-xs font-semibold text-slate-400 hover:text-white px-2 py-1 transition-colors"
          >
            {t.closeCamera}
          </button>
        </div>

      </div>
    </div>
  );
};

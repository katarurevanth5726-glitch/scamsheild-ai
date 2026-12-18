import React, { useEffect, useState } from 'react';
import {
  Globe,
  MessageSquare,
  Image as ImageIcon,
  QrCode,
  CreditCard,
  Clipboard,
  Sparkles,
  AlertCircle,
  RefreshCw,
  X,
  Scan,
  Copy,
  Check,
} from 'lucide-react';
import { AnalysisResult, SampleScanItem, ScanType } from '../../types';
import { TranslationDictionary } from '../../i18n/translations';
import { ImageUploader } from './ImageUploader';
import { CameraModal } from './CameraModal';
import { DemoSelector } from './DemoSelector';
import { apiService } from '../../services/api';
import { decodeQrFromImage, DecodedQRResult } from '../../utils/qrDecoder';

interface ScanFormProps {
  onScanComplete: (result: AnalysisResult) => void;
  t: TranslationDictionary;
  initialType?: ScanType;
}

export const ScanForm: React.FC<ScanFormProps> = ({
  onScanComplete,
  t,
  initialType = 'URL',
}) => {
  const [selectedType, setSelectedType] = useState<ScanType>(initialType);
  const [textContent, setTextContent] = useState('');
  const [imageBase64, setImageBase64] = useState<string | null>(null);
  const [imageMimeType, setImageMimeType] = useState('image/jpeg');
  const [isCameraOpen, setIsCameraOpen] = useState(false);
  const [isLoading, setIsLoading] = useState(false);
  const [isDecodingQr, setIsDecodingQr] = useState(false);
  const [qrDecodedData, setQrDecodedData] = useState<DecodedQRResult | null>(null);
  const [copiedQr, setCopiedQr] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  useEffect(() => {
    setSelectedType(initialType);
    setQrDecodedData(null);
    setErrorMessage(null);
    if (!['IMAGE', 'QR_CODE', 'PAYMENT'].includes(initialType)) {
      setImageBase64(null);
    }
  }, [initialType]);

  const tabs = [
    { id: 'URL' as ScanType, label: t.tabUrl, icon: Globe },
    { id: 'MESSAGE' as ScanType, label: t.tabMessage, icon: MessageSquare },
    { id: 'IMAGE' as ScanType, label: t.tabImage, icon: ImageIcon },
    { id: 'QR_CODE' as ScanType, label: t.tabQr, icon: QrCode },
    { id: 'PAYMENT' as ScanType, label: t.tabPayment, icon: CreditCard },
  ];

  const handlePasteClipboard = async () => {
    try {
      const text = await navigator.clipboard.readText();
      if (text) {
        setTextContent(text);
        setErrorMessage(null);
      }
    } catch (e) {
      console.warn('Clipboard read error:', e);
    }
  };

  const handleSelectSample = (sample: SampleScanItem) => {
    setSelectedType(sample.type);
    setTextContent(sample.content);
    setImageBase64(null);
    setQrDecodedData(null);
    setErrorMessage(null);
  };

  const handleLoadDemoResult = (result: AnalysisResult) => {
    onScanComplete(result);
  };

  const handleImageSelected = async (base64: string, mimeType: string) => {
    setImageBase64(base64);
    setImageMimeType(mimeType);
    setErrorMessage(null);

    // If on QR code tab, automatically attempt safe client-side QR extraction
    if (selectedType === 'QR_CODE') {
      setIsDecodingQr(true);
      try {
        const decoded = await decodeQrFromImage(base64);
        if (decoded) {
          setQrDecodedData(decoded);
          setTextContent(decoded.rawText);
        } else {
          setQrDecodedData(null);
        }
      } catch (err) {
        console.error('QR decode error:', err);
      } finally {
        setIsDecodingQr(false);
      }
    }
  };

  const handleRemoveImage = () => {
    setImageBase64(null);
    setQrDecodedData(null);
  };

  const handleCameraCapture = async (base64: string, mimeType: string) => {
    setImageBase64(base64);
    setImageMimeType(mimeType);
    setErrorMessage(null);

    if (selectedType === 'QR_CODE') {
      setIsDecodingQr(true);
      try {
        const decoded = await decodeQrFromImage(base64);
        if (decoded) {
          setQrDecodedData(decoded);
          setTextContent(decoded.rawText);
        } else {
          setQrDecodedData(null);
        }
      } catch (err) {
        console.error('QR decode error:', err);
      } finally {
        setIsDecodingQr(false);
      }
    }
  };

  const handleCopyQrText = () => {
    if (qrDecodedData?.rawText) {
      navigator.clipboard.writeText(qrDecodedData.rawText).then(() => {
        setCopiedQr(true);
        setTimeout(() => setCopiedQr(false), 2000);
      });
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMessage(null);

    // Validation
    if (selectedType === 'IMAGE') {
      if (!imageBase64 && !textContent.trim()) {
        setErrorMessage('Please upload a screenshot or enter the text from the image to analyze.');
        return;
      }
    } else {
      if (!textContent.trim() && !imageBase64) {
        setErrorMessage('Please enter or paste the content you want to analyze.');
        return;
      }
    }

    setIsLoading(true);

    try {
      const result = await apiService.analyze({
        type: selectedType,
        content: textContent.trim() || undefined,
        imageBase64: imageBase64 || undefined,
        imageMimeType: imageBase64 ? imageMimeType : undefined,
      });

      onScanComplete(result);
    } catch (err: any) {
      console.error('Scan submission error:', err);
      setErrorMessage(
        err?.message || 'Failed to complete analysis. Please check your connection and retry.'
      );
    } finally {
      setIsLoading(false);
    }
  };

  return (
    <div className="glass-card rounded-3xl p-5 sm:p-8 border border-slate-200 dark:border-dark-border shadow-xl">
      {/* 1. Category Switcher Tabs */}
      <div className="flex items-center space-x-1.5 overflow-x-auto pb-2 mb-6 scrollbar-none">
        {tabs.map((tab) => {
          const Icon = tab.icon;
          const isActive = selectedType === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              onClick={() => {
                setSelectedType(tab.id);
                setQrDecodedData(null);
                setErrorMessage(null);
                if (!['IMAGE', 'QR_CODE', 'PAYMENT'].includes(tab.id)) {
                  setImageBase64(null);
                }
              }}
              className={`flex items-center space-x-2 px-3.5 py-2.5 rounded-2xl text-xs sm:text-sm font-semibold whitespace-nowrap transition-all ${
                isActive
                  ? 'bg-brand-600 text-white shadow-md shadow-brand-500/30 ring-2 ring-brand-500/20'
                  : 'bg-slate-100 hover:bg-slate-200 dark:bg-dark-surface dark:hover:bg-dark-card text-slate-600 dark:text-slate-300'
              }`}
            >
              <Icon className="w-4 h-4" />
              <span>{tab.label}</span>
            </button>
          );
        })}
      </div>

      <form onSubmit={handleSubmit} className="space-y-4">
        {/* URL Scanner Input */}
        {selectedType === 'URL' && (
          <div className="space-y-2">
            <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
              <label htmlFor="url-input" className="font-semibold">
                Suspicious Link or Website Domain
              </label>
              <button
                type="button"
                onClick={handlePasteClipboard}
                className="flex items-center space-x-1 text-brand-600 dark:text-brand-400 hover:underline font-semibold"
              >
                <Clipboard className="w-3.5 h-3.5" />
                <span>{t.btnPasteClipboard}</span>
              </button>
            </div>

            <div className="relative">
              <input
                id="url-input"
                type="text"
                value={textContent}
                onChange={(e) => setTextContent(e.target.value)}
                placeholder={t.urlInputPlaceholder}
                className="w-full px-4 py-3.5 rounded-2xl bg-slate-50 dark:bg-dark-surface border border-slate-200 dark:border-dark-border text-slate-900 dark:text-white placeholder-slate-400 text-sm focus:outline-none focus:ring-2 focus:ring-brand-500/40 focus:border-brand-500 transition-all pr-10"
              />
              {textContent && (
                <button
                  type="button"
                  onClick={() => setTextContent('')}
                  className="absolute right-3 top-1/2 -translate-y-1/2 p-1 text-slate-400 hover:text-slate-600 dark:hover:text-slate-200"
                >
                  <X className="w-4 h-4" />
                </button>
              )}
            </div>
          </div>
        )}

        {/* Message / SMS Scanner Input */}
        {selectedType === 'MESSAGE' && (
          <div className="space-y-2">
            <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
              <label htmlFor="message-input" className="font-semibold">
                Suspicious SMS / Email / Chat Text
              </label>
              <button
                type="button"
                onClick={handlePasteClipboard}
                className="flex items-center space-x-1 text-brand-600 dark:text-brand-400 hover:underline font-semibold"
              >
                <Clipboard className="w-3.5 h-3.5" />
                <span>{t.btnPasteClipboard}</span>
              </button>
            </div>

            <div className="relative">
              <textarea
                id="message-input"
                rows={4}
                value={textContent}
                onChange={(e) => setTextContent(e.target.value)}
                placeholder={t.messageInputPlaceholder}
                className="w-full px-4 py-3 rounded-2xl bg-slate-50 dark:bg-dark-surface border border-slate-200 dark:border-dark-border text-slate-900 dark:text-white placeholder-slate-400 text-sm focus:outline-none focus:ring-2 focus:ring-brand-500/40 focus:border-brand-500 transition-all"
              />
            </div>
          </div>
        )}

        {/* Image / Screenshot Scanner Input */}
        {selectedType === 'IMAGE' && (
          <div className="space-y-3">
            <ImageUploader
              imagePreview={imageBase64}
              imageMimeType={imageMimeType}
              onImageSelected={handleImageSelected}
              onRemoveImage={handleRemoveImage}
              onOpenCamera={() => setIsCameraOpen(true)}
              t={t}
            />

            <div>
              <label
                htmlFor="image-notes"
                className="text-xs font-semibold text-slate-500 dark:text-slate-400 block mb-1"
              >
                Additional Context or Sender Notes (Optional)
              </label>
              <input
                id="image-notes"
                type="text"
                value={textContent}
                onChange={(e) => setTextContent(e.target.value)}
                placeholder="e.g. Received via WhatsApp from unknown +91 number claiming to be bank officer"
                className="w-full px-3.5 py-2.5 rounded-xl bg-slate-50 dark:bg-dark-surface border border-slate-200 dark:border-dark-border text-slate-900 dark:text-white placeholder-slate-400 text-xs focus:outline-none focus:ring-2 focus:ring-brand-500/40"
              />
            </div>
          </div>
        )}

        {/* QR Code Scanner Input */}
        {selectedType === 'QR_CODE' && (
          <div className="space-y-3">
            <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
              <label htmlFor="qr-input" className="font-semibold">
                Upload QR Image or Paste Encoded String
              </label>
              <button
                type="button"
                onClick={handlePasteClipboard}
                className="flex items-center space-x-1 text-brand-600 dark:text-brand-400 hover:underline font-semibold"
              >
                <Clipboard className="w-3.5 h-3.5" />
                <span>{t.btnPasteClipboard}</span>
              </button>
            </div>

            <div className="pt-1">
              <ImageUploader
                imagePreview={imageBase64}
                imageMimeType={imageMimeType}
                onImageSelected={handleImageSelected}
                onRemoveImage={handleRemoveImage}
                onOpenCamera={() => setIsCameraOpen(true)}
                t={t}
              />
            </div>

            {/* Extracted QR Payload Display (Correction #7: Passive display, never auto open or pay) */}
            {isDecodingQr && (
              <div className="p-3 rounded-xl bg-slate-100 dark:bg-dark-surface flex items-center space-x-2 text-xs text-slate-500">
                <RefreshCw className="w-3.5 h-3.5 animate-spin text-brand-500" />
                <span>Extracting QR code payload locally...</span>
              </div>
            )}

            {qrDecodedData && (
              <div className="p-3.5 rounded-2xl bg-slate-100 dark:bg-dark-surface border border-brand-500/30 space-y-2 animate-fade-in">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-bold text-brand-600 dark:text-brand-400 flex items-center">
                    <Scan className="w-3.5 h-3.5 mr-1" />
                    Extracted QR Content (Passive Display)
                  </span>
                  <button
                    type="button"
                    onClick={handleCopyQrText}
                    className="flex items-center space-x-1 text-[11px] font-semibold text-slate-600 dark:text-slate-300 hover:text-brand-500"
                  >
                    {copiedQr ? (
                      <Check className="w-3 h-3 text-emerald-500" />
                    ) : (
                      <Copy className="w-3 h-3" />
                    )}
                    <span>{copiedQr ? 'Copied' : 'Copy'}</span>
                  </button>
                </div>

                <div className="font-mono text-xs text-slate-800 dark:text-slate-200 bg-white dark:bg-dark-card p-2 rounded-xl border border-slate-200 dark:border-dark-border break-all">
                  {qrDecodedData.rawText}
                </div>

                {qrDecodedData.isUpi && qrDecodedData.upiParams && (
                  <div className="text-[11px] space-y-1 pt-1 border-t border-slate-200 dark:border-dark-border">
                    <div className="grid grid-cols-2 gap-1 font-mono text-[11px]">
                      {qrDecodedData.upiParams.pa && (
                        <div>
                          <span className="text-slate-400">Payee (pa): </span>
                          <span className="font-semibold text-slate-700 dark:text-slate-300">
                            {qrDecodedData.upiParams.pa}
                          </span>
                        </div>
                      )}
                      {qrDecodedData.upiParams.am && (
                        <div>
                          <span className="text-slate-400">Amount (am): </span>
                          <span className="font-semibold text-rose-600">
                            ₹{qrDecodedData.upiParams.am}
                          </span>
                        </div>
                      )}
                      {qrDecodedData.upiParams.pn && (
                        <div className="col-span-2">
                          <span className="text-slate-400">Name (pn): </span>
                          <span className="font-semibold text-slate-700 dark:text-slate-300">
                            {qrDecodedData.upiParams.pn}
                          </span>
                        </div>
                      )}
                    </div>
                    {qrDecodedData.upiFormatCheckNote && (
                      <p className="text-[10px] text-amber-600 dark:text-amber-400 leading-snug pt-1">
                        {qrDecodedData.upiFormatCheckNote}
                      </p>
                    )}
                  </div>
                )}
              </div>
            )}

            <input
              id="qr-input"
              type="text"
              value={textContent}
              onChange={(e) => setTextContent(e.target.value)}
              placeholder={t.qrInputPlaceholder}
              className="w-full px-4 py-3 rounded-2xl bg-slate-50 dark:bg-dark-surface border border-slate-200 dark:border-dark-border text-slate-900 dark:text-white placeholder-slate-400 text-xs focus:outline-none focus:ring-2 focus:ring-brand-500/40"
            />
          </div>
        )}

        {/* Payment / UPI Scanner Input */}
        {selectedType === 'PAYMENT' && (
          <div className="space-y-2">
            <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
              <label htmlFor="payment-input" className="font-semibold">
                Suspicious UPI ID / Payment Link / Collect Request
              </label>
              <button
                type="button"
                onClick={handlePasteClipboard}
                className="flex items-center space-x-1 text-brand-600 dark:text-brand-400 hover:underline font-semibold"
              >
                <Clipboard className="w-3.5 h-3.5" />
                <span>{t.btnPasteClipboard}</span>
              </button>
            </div>

            <input
              id="payment-input"
              type="text"
              value={textContent}
              onChange={(e) => setTextContent(e.target.value)}
              placeholder={t.paymentInputPlaceholder}
              className="w-full px-4 py-3.5 rounded-2xl bg-slate-50 dark:bg-dark-surface border border-slate-200 dark:border-dark-border text-slate-900 dark:text-white placeholder-slate-400 text-sm focus:outline-none focus:ring-2 focus:ring-brand-500/40 focus:border-brand-500 transition-all"
            />
          </div>
        )}

        {/* Error Alert */}
        {errorMessage && (
          <div className="p-3.5 rounded-2xl bg-rose-500/10 border border-rose-500/30 text-rose-700 dark:text-rose-400 text-xs sm:text-sm flex items-start space-x-2.5 animate-fade-in">
            <AlertCircle className="w-5 h-5 flex-shrink-0 mt-0.5" />
            <div className="flex-1 leading-relaxed">{errorMessage}</div>
          </div>
        )}

        {/* Submit Action Button */}
        <button
          type="submit"
          disabled={isLoading}
          className="w-full flex items-center justify-center space-x-2 py-4 px-6 rounded-2xl text-sm sm:text-base font-bold text-white bg-gradient-to-r from-brand-600 via-brand-600 to-brand-700 hover:from-brand-500 hover:to-brand-600 shadow-lg shadow-brand-500/30 active:scale-[0.99] disabled:opacity-60 disabled:cursor-not-allowed transition-all"
        >
          {isLoading ? (
            <>
              <RefreshCw className="w-5 h-5 animate-spin" />
              <span>{t.btnAnalyzing}</span>
            </>
          ) : (
            <>
              <Sparkles className="w-5 h-5" />
              <span>{t.btnAnalyze}</span>
            </>
          )}
        </button>
      </form>

      {/* 2. Interactive Demo Presets with instant offline result loading */}
      <DemoSelector
        selectedType={selectedType}
        onSelectSample={handleSelectSample}
        onLoadDemoResult={handleLoadDemoResult}
      />

      {/* 3. Live Camera Modal */}
      <CameraModal
        isOpen={isCameraOpen}
        onClose={() => setIsCameraOpen(false)}
        onCapture={handleCameraCapture}
        t={t}
      />
    </div>
  );
};

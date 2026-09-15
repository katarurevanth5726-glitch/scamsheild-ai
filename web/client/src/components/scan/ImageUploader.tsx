import React, { useRef, useState } from 'react';
import { UploadCloud, Camera, Image as ImageIcon, X, AlertCircle, RefreshCw } from 'lucide-react';
import { TranslationDictionary } from '../../i18n/translations';

interface ImageUploaderProps {
  imagePreview: string | null;
  imageMimeType: string;
  onImageSelected: (base64: string, mimeType: string, filename?: string) => void;
  onRemoveImage: () => void;
  onOpenCamera: () => void;
  t: TranslationDictionary;
}

const MAX_FILE_SIZE_BYTES = 15 * 1024 * 1024; // 15MB
const ALLOWED_MIME_TYPES = ['image/jpeg', 'image/png', 'image/webp', 'image/gif', 'image/bmp'];

export const ImageUploader: React.FC<ImageUploaderProps> = ({
  imagePreview,
  imageMimeType,
  onImageSelected,
  onRemoveImage,
  onOpenCamera,
  t,
}) => {
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [isDragging, setIsDragging] = useState(false);
  const [validationError, setValidationError] = useState<string | null>(null);

  const processFile = (file: File) => {
    setValidationError(null);

    if (!ALLOWED_MIME_TYPES.includes(file.type.toLowerCase())) {
      setValidationError('Unsupported file format. Please upload a PNG, JPEG, WEBP, or GIF screenshot.');
      return;
    }

    if (file.size > MAX_FILE_SIZE_BYTES) {
      setValidationError(`Image size exceeds 15MB limit (${(file.size / (1024 * 1024)).toFixed(1)}MB). Please choose a smaller image.`);
      return;
    }

    const reader = new FileReader();
    reader.onload = (e) => {
      const base64 = e.target?.result as string;
      if (base64) {
        onImageSelected(base64, file.type, file.name);
      }
    };
    reader.onerror = () => {
      setValidationError('Failed to read image file. Please try again.');
    };
    reader.readAsDataURL(file);
  };

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (file) {
      processFile(file);
    }
  };

  const handleDragOver = (e: React.DragEvent) => {
    e.preventDefault();
    setIsDragging(true);
  };

  const handleDragLeave = () => {
    setIsDragging(false);
  };

  const handleDrop = (e: React.DragEvent) => {
    e.preventDefault();
    setIsDragging(false);
    const file = e.dataTransfer.files?.[0];
    if (file) {
      processFile(file);
    }
  };

  return (
    <div className="space-y-3">
      <input
        ref={fileInputRef}
        type="file"
        accept="image/png,image/jpeg,image/webp,image/gif"
        onChange={handleFileChange}
        className="hidden"
      />

      {/* If Image is Selected -> Show Preview */}
      {imagePreview ? (
        <div className="relative rounded-2xl overflow-hidden border-2 border-brand-500/40 bg-slate-950 p-2 group animate-scale-in">
          <div className="relative aspect-video max-h-72 w-full rounded-xl overflow-hidden flex items-center justify-center bg-slate-900">
            <img
              src={imagePreview}
              alt="Screenshot for analysis"
              className="max-h-full max-w-full object-contain"
            />

            {/* Quick Action Overlay */}
            <div className="absolute top-2 right-2 flex items-center space-x-1.5">
              <button
                type="button"
                onClick={() => fileInputRef.current?.click()}
                className="p-1.5 rounded-lg bg-black/60 hover:bg-black/80 text-white backdrop-blur-sm transition-colors text-xs font-semibold flex items-center space-x-1"
                title="Change Image"
              >
                <RefreshCw className="w-3.5 h-3.5" />
                <span className="hidden sm:inline">Change</span>
              </button>

              <button
                type="button"
                onClick={onRemoveImage}
                className="p-1.5 rounded-lg bg-rose-600/80 hover:bg-rose-700 text-white backdrop-blur-sm transition-colors"
                title={t.removeImage}
              >
                <X className="w-4 h-4" />
              </button>
            </div>
          </div>

          <div className="px-2 py-1.5 flex items-center justify-between text-[11px] text-slate-400">
            <div className="flex items-center space-x-1.5">
              <ImageIcon className="w-3.5 h-3.5 text-brand-400" />
              <span>Screenshot ready for OCR & threat analysis</span>
            </div>
            <span className="font-mono uppercase">{imageMimeType.replace('image/', '')}</span>
          </div>
        </div>
      ) : (
        /* Upload Dropzone */
        <div
          onDragOver={handleDragOver}
          onDragLeave={handleDragLeave}
          onDrop={handleDrop}
          onClick={() => fileInputRef.current?.click()}
          className={`relative rounded-2xl border-2 border-dashed p-6 sm:p-8 text-center cursor-pointer transition-all duration-200 ${
            isDragging
              ? 'border-brand-500 bg-brand-50/50 dark:bg-brand-950/30 scale-[1.01]'
              : 'border-slate-300 dark:border-dark-border hover:border-brand-400 hover:bg-slate-50 dark:hover:bg-dark-surface/50'
          }`}
        >
          <div className="flex flex-col items-center justify-center space-y-3">
            <div className="w-12 h-12 rounded-2xl bg-brand-50 dark:bg-brand-950/60 text-brand-600 dark:text-brand-400 flex items-center justify-center border border-brand-200 dark:border-brand-800 shadow-sm">
              <UploadCloud className="w-6 h-6" />
            </div>

            <div className="space-y-1">
              <p className="text-sm font-semibold text-slate-800 dark:text-slate-200">
                {t.dragDropImage}
              </p>
              <p className="text-xs text-brand-600 dark:text-brand-400 font-medium">
                {t.orSelectFile}
              </p>
            </div>

            <p className="text-[11px] text-slate-400 dark:text-slate-500">
              {t.imageSizeLimit}
            </p>
          </div>
        </div>
      )}

      {/* Alternative Options Buttons: Camera & Direct Gallery */}
      <div className="flex items-center justify-between gap-2 pt-1">
        <button
          type="button"
          onClick={onOpenCamera}
          className="flex-1 flex items-center justify-center space-x-1.5 py-2.5 px-3 rounded-xl text-xs font-semibold bg-slate-100 hover:bg-slate-200 dark:bg-dark-surface dark:hover:bg-dark-card text-slate-700 dark:text-slate-200 border border-slate-200 dark:border-dark-border transition-colors active:scale-98"
        >
          <Camera className="w-4 h-4 text-brand-500" />
          <span>{t.btnCameraCapture}</span>
        </button>

        <button
          type="button"
          onClick={() => fileInputRef.current?.click()}
          className="flex-1 flex items-center justify-center space-x-1.5 py-2.5 px-3 rounded-xl text-xs font-semibold bg-slate-100 hover:bg-slate-200 dark:bg-dark-surface dark:hover:bg-dark-card text-slate-700 dark:text-slate-200 border border-slate-200 dark:border-dark-border transition-colors active:scale-98"
        >
          <ImageIcon className="w-4 h-4 text-emerald-500" />
          <span>{t.btnUploadScreenshot}</span>
        </button>
      </div>

      {/* Validation Error Banner */}
      {validationError && (
        <div className="p-3 rounded-xl bg-rose-500/10 border border-rose-500/30 text-rose-700 dark:text-rose-400 text-xs flex items-center space-x-2 animate-fade-in">
          <AlertCircle className="w-4 h-4 flex-shrink-0" />
          <span>{validationError}</span>
        </div>
      )}
    </div>
  );
};

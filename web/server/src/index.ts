import express, { Request, Response, NextFunction } from 'express';
import cors from 'cors';
import dotenv from 'dotenv';
import path from 'path';
import fs from 'fs';
import { fileURLToPath } from 'url';
import { z } from 'zod';
import { geminiService } from './gemini.js';
import { SAMPLE_SCANS } from './samples.js';
import { AnalyzeRequest } from './types.js';

// Load environment variables strictly from server/root
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
dotenv.config({ path: path.resolve(__dirname, '../../.env') });
dotenv.config({ path: path.resolve(__dirname, '../.env') });
dotenv.config();

const app = express();
const PORT = process.env.PORT || 5000;

// Security & CORS
app.use(
  cors({
    origin: '*',
    methods: ['GET', 'POST', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization'],
  })
);

// Body limit set to 15mb to comfortably handle base64 encoding overhead of 10mb images
app.use(express.json({ limit: '15mb' }));
app.use(express.urlencoded({ extended: true, limit: '15mb' }));

// Maximum decoded binary file size limit: 10 MB
const MAX_DECODED_IMAGE_SIZE_BYTES = 10 * 1024 * 1024;

const ALLOWED_MIME_TYPES = [
  'image/jpeg',
  'image/png',
  'image/webp',
  'image/gif',
  'image/bmp',
];

/**
 * Validates image magic bytes to verify genuine image header
 */
function validateImageHeader(buffer: Buffer, mimeType: string): boolean {
  if (buffer.length < 8) return false;

  // JPEG: FF D8 FF
  if (mimeType === 'image/jpeg') {
    return buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff;
  }
  // PNG: 89 50 4E 47 0D 0A 1A 0A
  if (mimeType === 'image/png') {
    return (
      buffer[0] === 0x89 &&
      buffer[1] === 0x50 &&
      buffer[2] === 0x4e &&
      buffer[3] === 0x47
    );
  }
  // WebP: RIFF ... WEBP (52 49 46 46 ... 57 45 42 50)
  if (mimeType === 'image/webp') {
    const isRiff =
      buffer[0] === 0x52 &&
      buffer[1] === 0x49 &&
      buffer[2] === 0x46 &&
      buffer[3] === 0x46;
    const isWebp =
      buffer.length >= 12 &&
      buffer[8] === 0x57 &&
      buffer[9] === 0x45 &&
      buffer[10] === 0x42 &&
      buffer[11] === 0x50;
    return isRiff && isWebp;
  }
  // GIF: GIF87a or GIF89a (47 49 46 38)
  if (mimeType === 'image/gif') {
    return (
      buffer[0] === 0x47 &&
      buffer[1] === 0x49 &&
      buffer[2] === 0x46 &&
      buffer[3] === 0x38
    );
  }
  // BMP: BM (42 4D)
  if (mimeType === 'image/bmp') {
    return buffer[0] === 0x42 && buffer[1] === 0x4d;
  }

  return true;
}

// Input Validation Schema
const AnalyzeSchema = z
  .object({
    type: z.enum(['URL', 'MESSAGE', 'IMAGE', 'QR_CODE', 'PAYMENT'] as const),
    content: z.string().max(10000).optional(),
    imageBase64: z.string().optional(),
    imageMimeType: z
      .string()
      .optional()
      .refine(
        (val: string | undefined) => !val || ALLOWED_MIME_TYPES.includes(val.toLowerCase()),
        {
          message:
            'Unsupported image format. Supported formats: JPEG, PNG, WEBP, GIF, BMP.',
        }
      ),
    metadata: z.record(z.string()).optional(),
  })
  .refine(
    (data: { content?: string; imageBase64?: string }) =>
      (Boolean(data.content && data.content.trim().length > 0)) ||
      (Boolean(data.imageBase64 && data.imageBase64.length > 0)),
    {
      message: 'Please provide either text content or an image screenshot to analyze.',
    }
  );

// 1. Health & Configuration Status (/api/health and /api/status)
const buildHealthPayload = () => {
  const isConfigured = geminiService.isConfigured();
  return {
    status: 'ok',
    timestamp: Date.now(),
    service: 'ScamShield AI Analysis Engine',
    backendOnline: true,
    aiConfigured: isConfigured,
    geminiConfigured: isConfigured,
    localScanningAvailable: true,
    model: geminiService.getModelName(),
    info: isConfigured
      ? 'Gemini Threat Intelligence Engine is configured and ready.'
      : 'GEMINI_API_KEY is not configured in web/.env. Set your key to enable live AI scans.',
  };
};

app.get('/api/health', (_req: Request, res: Response) => {
  res.json(buildHealthPayload());
});

app.get('/api/status', (_req: Request, res: Response) => {
  res.json(buildHealthPayload());
});

// 2. Demo Samples (Pre-bundled backend reference)
app.get('/api/samples', (_req: Request, res: Response) => {
  res.json({
    samples: SAMPLE_SCANS,
  });
});

// 3. Scam Risk Analysis Endpoint
app.post('/api/analyze', async (req: Request, res: Response) => {
  try {
    // Validate request schema
    const parseResult = AnalyzeSchema.safeParse(req.body);
    if (!parseResult.success) {
      return res.status(400).json({
        error: 'Invalid analysis input',
        details: parseResult.error.errors.map((e: z.ZodIssue) => e.message),
      });
    }

    const requestData: AnalyzeRequest = parseResult.data;

    // Validate decoded image file size & format if imageBase64 is supplied
    if (requestData.imageBase64) {
      const cleanBase64 = requestData.imageBase64.replace(
        /^data:image\/[a-zA-Z+]+;base64,/,
        ''
      );

      // Verify decoded byte size
      const imageBuffer = Buffer.from(cleanBase64, 'base64');
      if (imageBuffer.length > MAX_DECODED_IMAGE_SIZE_BYTES) {
        return res.status(400).json({
          error: 'Image file too large',
          message: `Decoded image size (${(
            imageBuffer.length /
            (1024 * 1024)
          ).toFixed(2)} MB) exceeds the 10 MB server limit. Please upload a smaller screenshot.`,
        });
      }

      if (imageBuffer.length < 10) {
        return res.status(400).json({
          error: 'Invalid image data',
          message: 'The provided image payload is empty or corrupted.',
        });
      }

      const mimeType = (requestData.imageMimeType || 'image/jpeg').toLowerCase();
      if (!validateImageHeader(imageBuffer, mimeType)) {
        return res.status(400).json({
          error: 'Invalid image header',
          message: `Image data does not match the declared MIME type header (${mimeType}).`,
        });
      }
    }

    // Check if API key is configured — NEVER silently simulate live analysis
    if (!geminiService.isConfigured()) {
      return res.status(503).json({
        error: 'Gemini API is not configured',
        message:
          'GEMINI_API_KEY is not configured on the server. Please add your GEMINI_API_KEY in web/.env to perform live AI analysis. You can also explore local pre-bundled demo samples offline.',
        configured: false,
      });
    }

    // geminiService enforces its own unified 18-second timeout
    const result = await geminiService.analyze(requestData);

    return res.json({
      success: true,
      result,
    });
  } catch (error: unknown) {
    const errObj = error as { name?: string; message?: string };
    console.error('Analysis error:', errObj?.name || 'Error');
    const errorMessage =
      errObj?.message || 'Failed to complete scam risk assessment';

    if (errObj?.name === 'TimeoutError' || errObj?.name === 'AbortError' || errorMessage.includes('deadline exceeded')) {
      return res.status(504).json({
        error: 'AI Request Timeout',
        message: 'Gemini analysis timed out. Please retry in a few moments.',
      });
    }

    // Handle authentication / quota errors specifically
    if (
      errorMessage.includes('API_KEY_INVALID') ||
      errorMessage.includes('401') ||
      errorMessage.includes('403') ||
      errorMessage.includes('unregistered')
    ) {
      return res.status(401).json({
        error: 'Invalid Gemini API Key',
        message:
          'The provided Gemini API key is invalid or unauthorized. Please verify your GEMINI_API_KEY in web/.env.',
      });
    }

    if (
      errorMessage.includes('RESOURCE_EXHAUSTED') ||
      errorMessage.includes('429')
    ) {
      return res.status(429).json({
        error: 'AI Rate Limit Exceeded',
        message:
          'Gemini API quota or rate limit exceeded. Please retry in a few moments.',
      });
    }

    return res.status(500).json({
      error: 'Analysis Failed',
      message: 'Failed to complete scam risk assessment safely.',
    });
  }
});

// Serve static client assets in production if client/dist exists
const clientDistPath = path.resolve(__dirname, '../../client/dist');
if (fs.existsSync(clientDistPath)) {
  console.log(`[ScamShield AI] Serving static frontend from: ${clientDistPath}`);
  app.use(express.static(clientDistPath));
  app.get('*', (req: Request, res: Response) => {
    if (req.path.startsWith('/api')) {
      return res.status(404).json({ error: 'API endpoint not found' });
    }
    res.sendFile(path.join(clientDistPath, 'index.html'));
  });
} else {
  // 404 handler for API-only mode
  app.use((_req: Request, res: Response) => {
    res.status(404).json({ error: 'Endpoint not found' });
  });
}

// Error handling middleware
app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
  const errObj = err as { message?: string };
  console.error('Unhandled server error:', err);
  res.status(500).json({
    error: 'Internal Server Error',
    message: errObj?.message || 'An unexpected error occurred.',
  });
});

const httpServer = app.listen(PORT, () => {
  console.log(`[ScamShield AI] Backend Server running on http://localhost:${PORT}`);
  console.log(
    `[ScamShield AI] Active Gemini Model: ${geminiService.getModelName()}`
  );
  console.log(
    `[ScamShield AI] Gemini API Configured: ${
      geminiService.isConfigured() ? 'YES' : 'NO (Add key in web/.env)'
    }`
  );
});
httpServer.keepAliveTimeout = 65_000;
httpServer.headersTimeout = 66_000;

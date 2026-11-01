/**
 * ScamShield AI - Screenshot & Image Security Service
 * Module 4 Service
 */

import { validateImageBase64 } from '../validators/image.validator.mjs';

/**
 * Assesses an uploaded screenshot or photo locally.
 * If AI is off or unavailable, safely returns the UNABLE status without fabricating results.
 * @param {string} imageBase64
 * @param {string} [contextText]
 * @returns {Record<string, any>}
 */
export function assessImage(imageBase64, contextText = '') {
  const imgCheck = validateImageBase64(imageBase64);
  if (!imgCheck.valid) {
    throw new Error(imgCheck.error);
  }

  const technicalDetails = {
    'Image Format': imgCheck.mime,
    'File Size': `${(imgCheck.sizeBytes / 1024).toFixed(1)} KB`,
    'Context': contextText ? contextText.slice(0, 100) : 'None provided'
  };

  return {
    scanType: 'IMAGE',
    assessed: false,
    riskScore: null,
    scoreMax: 5,
    scoringVersion: 'rubric-v1',
    riskLevel: 'UNABLE',
    scoreLabel: 'Unable to Assess',
    scoreReason: 'Image analysis requires configured Gemini AI and your consent. No image risk score was generated.',
    signals: [],
    technicalDetails,
    explanation: 'Image analysis requires configured Gemini AI and your consent. No image risk score was generated.',
    recommendations: [
      'Enable AI analysis or paste visible text into the SMS & Message Analyzer.',
      'Remember that screenshot visual appearance alone can be easily spoofed using payment generation apps.'
    ],
    analysisEngine: 'Unavailable'
  };
}

/**
 * ScamShield AI - SMS & Message Validator
 * Module 3: SMS, WhatsApp, Telegram & Pasted Text Analyzer
 */

export const MAX_MESSAGE_LENGTH = 15000;

export const SENDER_FORMAT_REGEX = /^(?:[A-Z0-9-]{3,12}|\+?[0-9\s-]{7,18}|[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})?$/;

/**
 * Validates message content and optional sender info.
 * @param {string} content
 * @param {string} [sender]
 * @returns {{ valid: boolean, error?: string, content?: string, sender?: string, charCount?: number, wordCount?: number }}
 */
export function validateMessage(content, sender = '') {
  if (content === undefined || content === null) {
    return { valid: false, error: 'Paste or type a message to analyze.' };
  }

  if (typeof content !== 'string') {
    return { valid: false, error: 'Message must be text content.' };
  }

  const trimmed = content.trim();
  if (!trimmed) {
    return { valid: false, error: 'Paste or type a message to analyze.' };
  }

  if (trimmed.length > MAX_MESSAGE_LENGTH) {
    return { valid: false, error: `Message is too long (${trimmed.length} characters). Maximum allowed is ${MAX_MESSAGE_LENGTH.toLocaleString()} characters.` };
  }

  let cleanSender = (typeof sender === 'string' ? sender.trim() : '');
  if (cleanSender.length > 50) {
    cleanSender = cleanSender.slice(0, 50);
  }

  const wordCount = trimmed.split(/\s+/).filter(Boolean).length;

  return {
    valid: true,
    content: trimmed,
    sender: cleanSender || 'Unknown sender',
    charCount: trimmed.length,
    wordCount
  };
}

/**
 * Extracts phrases matching known scam categories for highlight in the message UI.
 * @param {string} text
 * @returns {Array<{ phrase: string, category: string, startIndex: number, endIndex: number }>}
 */
export function extractSuspiciousPhrases(text) {
  if (!text || typeof text !== 'string') return [];
  const results = [];

  const patterns = [
    { category: 'CREDENTIAL_THEFT', regex: /\b(share|send|enter|verify|provide|give)\b.{0,30}\b(otp|pin|password|cvv)\b/gi },
    { category: 'URGENCY', regex: /\b(urgent|urgently|immediately|within 24 hours|expire today|last chance|final notice|act now)\b/gi },
    { category: 'THREAT', regex: /\b(blocked|suspended|disconnected|arrest|arrested|legal action|penalty|deactivated|court order)\b/gi },
    { category: 'IMPERSONATION', regex: /\b(police|cbi|rbi|income tax|customs|cyber crime|electricity board|official customer care)\b/gi },
    { category: 'REMOTE_ACCESS', regex: /\b(anydesk|teamviewer|quicksupport|rustdesk|remote control|screen share)\b/gi },
    { category: 'ADVANCE_FEE', regex: /\b(registration fee|processing fee|security deposit|claim fee)\b/gi },
    { category: 'PRIZE_LOTTERY', regex: /\b(won ₹|lucky winner|lottery prize|cash reward of ₹)\b/gi },
    { category: 'SUSPICIOUS_LINK', regex: /https?:\/\/[^\s<>]+/gi }
  ];

  for (const { category, regex } of patterns) {
    let match;
    while ((match = regex.exec(text)) !== null) {
      results.push({
        phrase: match[0],
        category,
        startIndex: match.index,
        endIndex: match.index + match[0].length
      });
    }
  }

  return results;
}

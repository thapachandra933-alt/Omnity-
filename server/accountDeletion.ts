import crypto from 'node:crypto';

export const DELETION_CODE_LENGTH = 6;
export const DELETION_CODE_TTL_MS = 10 * 60 * 1000; // 10 minutes
export const DELETION_RESEND_COOLDOWN_MS = 60 * 1000; // 60 seconds
export const DELETION_MAX_SENDS_PER_HOUR = 5;
export const DELETION_MAX_VERIFY_ATTEMPTS = 5;

const EMAIL_PATTERN = /^[^\s@<>()[\]\\,;:"']+@[^\s@<>()[\]\\,;:"']+\.[^\s@<>()[\]\\,;:"']{2,}$/;

export interface PendingDeletionChallenge {
  uid: string;
  recipientEmail: string;
  salt: string;
  codeHash: string;
  expiresAtMs: number;
  attemptsLeft: number;
  createdAtMs: number;
}

export function generateSixDigitCode(): string {
  return crypto.randomInt(100000, 1000000).toString();
}

export function createCodeSalt(): string {
  return crypto.randomBytes(16).toString('hex');
}

export function hashDeletionCode(code: string, salt: string): string {
  return crypto.scryptSync(code, salt, 32).toString('hex');
}

export function verifyDeletionCodeHash(
  candidateCode: string,
  salt: string,
  expectedHashHex: string
): boolean {
  const clean = candidateCode.trim();
  if (!/^\d{6}$/.test(clean)) return false;
  if (!salt || !expectedHashHex) return false;
  const candidateBuf = Buffer.from(hashDeletionCode(clean, salt), 'hex');
  const expectedBuf = Buffer.from(expectedHashHex, 'hex');
  if (candidateBuf.length !== expectedBuf.length) return false;
  return crypto.timingSafeEqual(candidateBuf, expectedBuf);
}

export function sanitizeEmailHeaderValue(raw: string): string {
  return raw.replace(/[\r\n\0<>]+/g, ' ').replace(/\s+/g, ' ').trim();
}

export function isValidRecipientEmail(raw: string): boolean {
  const clean = raw.trim();
  if (clean.length < 5 || clean.length > 254) return false;
  if (/[\r\n\0]/.test(clean)) return false;
  return EMAIL_PATTERN.test(clean);
}

export function maskEmailAddress(raw: string): string {
  const clean = raw.trim();
  const atIdx = clean.indexOf('@');
  if (atIdx <= 0) return clean;
  const local = clean.slice(0, atIdx);
  const domain = clean.slice(atIdx + 1);
  if (local.length <= 2) {
    return `${local[0] || '*'}*@${domain}`;
  }
  return `${local.slice(0, 2)}${'*'.repeat(Math.min(4, local.length - 2))}@${domain}`;
}

export function escapeHtml(raw: string): string {
  return raw
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function toBase64Url(input: string | Buffer): string {
  return Buffer.from(input)
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
}

export function buildGmailDeletionCodeRawMessage(params: {
  to: string;
  displayName: string;
  code: string;
  expiresMinutes?: number;
}): string {
  const safeTo = sanitizeEmailHeaderValue(params.to);
  if (!isValidRecipientEmail(safeTo)) {
    throw new Error('Invalid recipient email address.');
  }
  const safeCode = params.code.trim();
  if (!/^\d{6}$/.test(safeCode)) {
    throw new Error('Verification code must be 6 digits.');
  }
  const safeName = sanitizeEmailHeaderValue(params.displayName || 'Omnity User').slice(0, 60) || 'Omnity User';
  const expiresMinutes = Math.max(1, Math.min(60, Math.round(params.expiresMinutes ?? 10)));
  const subject = `${safeCode} is your Omnity account deletion code`;
  const encodedSubject = `=?UTF-8?B?${Buffer.from(subject, 'utf8').toString('base64')}?=`;
  const boundary = `omnity_${crypto.randomBytes(12).toString('hex')}`;

  const textBody = [
    `Hello ${safeName},`,
    '',
    `Your 6-digit verification code to permanently delete your Omnity account is: ${safeCode}`,
    '',
    `This code expires in ${expiresMinutes} minutes.`,
    'Deleting your account is permanent and cannot be undone.',
    '',
    'If you did not request this deletion, you can safely ignore this email and your account will remain active.',
    '',
    '— Omnity',
  ].join('\r\n');

  const htmlBody = [
    '<!doctype html><html><body style="font-family:-apple-system,BlinkMacSystemFont,\'Segoe UI\',sans-serif;background:#f8fafc;padding:24px;color:#0f172a;">',
    '<div style="max-width:480px;margin:0 auto;background:#ffffff;border:1px solid #e2e8f0;border-radius:12px;padding:28px;">',
    '<h2 style="margin:0 0 12px;font-size:18px;font-weight:700;color:#0f172a;">Confirm Omnity Account Deletion</h2>',
    `<p style="margin:0 0 16px;font-size:14px;line-height:1.5;color:#334155;">Hello ${escapeHtml(safeName)}, enter the 6-digit verification code below in Settings to permanently delete your Omnity account:</p>`,
    `<div style="margin:20px 0;padding:16px;border-radius:10px;background:#fef2f2;border:1px solid #fecaca;text-align:center;font-family:'SFMono-Regular',Consolas,monospace;font-size:28px;font-weight:700;letter-spacing:8px;color:#b91c1c;">${safeCode}</div>`,
    `<p style="margin:0 0 12px;font-size:13px;line-height:1.5;color:#475569;">This code expires in <strong>${expiresMinutes} minutes</strong>. Deleting your account is permanent and cannot be undone.</p>`,
    '<p style="margin:0;font-size:12px;line-height:1.5;color:#64748b;">If you did not request this, you can safely ignore this email.</p>',
    '</div></body></html>',
  ].join('');

  const mime = [
    `To: ${safeTo}`,
    `Subject: ${encodedSubject}`,
    'MIME-Version: 1.0',
    `Content-Type: multipart/alternative; boundary="${boundary}"`,
    '',
    `--${boundary}`,
    'Content-Type: text/plain; charset="UTF-8"',
    'Content-Transfer-Encoding: 8bit',
    '',
    textBody,
    '',
    `--${boundary}`,
    'Content-Type: text/html; charset="UTF-8"',
    'Content-Transfer-Encoding: 8bit',
    '',
    htmlBody,
    '',
    `--${boundary}--`,
  ].join('\r\n');

  return toBase64Url(mime);
}

export interface ClassifiedGmailError {
  httpStatus: number;
  code?: 'GMAIL_REAUTH_REQUIRED' | 'GMAIL_API_DISABLED' | 'GMAIL_SEND_FAILED';
  message: string;
}

export function classifyGmailSendError(
  status: number,
  payload: {
    error?: {
      status?: string;
      message?: string;
      errors?: Array<{ reason?: string; message?: string }>;
    };
  } | null | undefined
): ClassifiedGmailError {
  const errObj = payload?.error;
  const apiMessage = typeof errObj?.message === 'string' ? errObj.message.trim() : '';
  const apiStatus = typeof errObj?.status === 'string' ? errObj.status.trim() : '';
  const reasons = Array.isArray(errObj?.errors)
    ? errObj.errors.map((e) => (typeof e?.reason === 'string' ? e.reason.trim() : '')).filter(Boolean)
    : [];

  const isDisabled =
    reasons.includes('accessNotConfigured') ||
    apiStatus === 'PERMISSION_DENIED' && /not been used in project|is disabled|service_disabled/i.test(apiMessage) ||
    /gmail api has not been used|gmail api is disabled|service_disabled/i.test(apiMessage);

  if (isDisabled) {
    return {
      httpStatus: 502,
      code: 'GMAIL_API_DISABLED',
      message:
        'Gmail API is not enabled on this Google Cloud project yet. Enable the Gmail API in Google Cloud Console and try again.',
    };
  }

  const isRateLimit =
    status === 429 ||
    reasons.includes('rateLimitExceeded') ||
    reasons.includes('userRateLimitExceeded') ||
    reasons.includes('dailyLimitExceeded');

  if (isRateLimit) {
    return {
      httpStatus: 429,
      code: 'GMAIL_SEND_FAILED',
      message: apiMessage || 'Gmail sending limit reached right now. Please wait a moment and try again.',
    };
  }

  const isAuthOrScopeError =
    status === 401 ||
    apiStatus === 'UNAUTHENTICATED' ||
    reasons.includes('authError') ||
    reasons.includes('insufficientPermissions') ||
    reasons.includes('forbidden') && /insufficient|scope/i.test(apiMessage) ||
    /insufficient authentication scopes|invalid credentials|login required|access token/i.test(apiMessage);

  if (isAuthOrScopeError || (status === 403 && reasons.length === 0)) {
    return {
      httpStatus: 401,
      code: 'GMAIL_REAUTH_REQUIRED',
      message:
        'Google Mail send permission was not granted or expired. Allow sending email in the Google popup and try again.',
    };
  }

  return {
    httpStatus: 502,
    code: 'GMAIL_SEND_FAILED',
    message: apiMessage || 'Google Mail could not send the 6-digit code right now. Please try again.',
  };
}


import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildGmailDeletionCodeRawMessage,
  classifyGmailSendError,
  createCodeSalt,
  escapeHtml,
  generateSixDigitCode,
  hashDeletionCode,
  isValidRecipientEmail,
  maskEmailAddress,
  sanitizeEmailHeaderValue,
  verifyDeletionCodeHash,
} from './accountDeletion';

test('generateSixDigitCode returns exactly 6 numeric digits', () => {
  for (let i = 0; i < 50; i += 1) {
    const code = generateSixDigitCode();
    assert.match(code, /^\d{6}$/);
    const n = Number(code);
    assert.ok(n >= 100000 && n <= 999999);
  }
});

test('hashDeletionCode and verifyDeletionCodeHash validate exact matches only', () => {
  const code = '482913';
  const salt = createCodeSalt();
  const hash = hashDeletionCode(code, salt);

  assert.equal(verifyDeletionCodeHash('482913', salt, hash), true);
  assert.equal(verifyDeletionCodeHash(' 482913 ', salt, hash), true);
  assert.equal(verifyDeletionCodeHash('482914', salt, hash), false);
  assert.equal(verifyDeletionCodeHash('48291', salt, hash), false);
  assert.equal(verifyDeletionCodeHash('abcdef', salt, hash), false);
  assert.equal(verifyDeletionCodeHash(code, createCodeSalt(), hash), false);
});

test('isValidRecipientEmail validates formats and rejects header injection', () => {
  assert.equal(isValidRecipientEmail('user@gmail.com'), true);
  assert.equal(isValidRecipientEmail('first.last+tag@example.co.uk'), true);
  assert.equal(isValidRecipientEmail(''), false);
  assert.equal(isValidRecipientEmail('not-an-email'), false);
  assert.equal(isValidRecipientEmail('user@gmail.com\r\nBcc: evil@attacker.com'), false);
});

test('maskEmailAddress obscures local part safely', () => {
  assert.equal(maskEmailAddress('thapachandra933@gmail.com'), 'th****@gmail.com');
  assert.equal(maskEmailAddress('ab@gmail.com'), 'a*@gmail.com');
  assert.equal(maskEmailAddress('abc@gmail.com'), 'ab*@gmail.com');
});

test('sanitizeEmailHeaderValue strips newlines and angle brackets', () => {
  assert.equal(sanitizeEmailHeaderValue('Alice\r\nBcc: evil@x.com'), 'Alice Bcc: evil@x.com');
  assert.equal(sanitizeEmailHeaderValue('<admin@omnity.app>'), 'admin@omnity.app');
  assert.equal(escapeHtml('<script>alert(1)</script>'), '&lt;script&gt;alert(1)&lt;/script&gt;');
});

test('buildGmailDeletionCodeRawMessage creates valid base64url MIME containing the code', () => {
  const raw = buildGmailDeletionCodeRawMessage({
    to: 'user@gmail.com',
    displayName: 'Omnity <Test>',
    code: '654321',
    expiresMinutes: 10,
  });

  // Must be base64url without +, /, or =
  assert.doesNotMatch(raw, /[+/=]/);

  const decoded = Buffer.from(raw, 'base64url').toString('utf8');
  assert.match(decoded, /^To: user@gmail\.com\r\n/);
  assert.match(decoded, /Content-Type: multipart\/alternative;/);
  assert.match(decoded, /654321/);
  assert.match(decoded, /10 minutes/);
  assert.doesNotMatch(decoded, /Omnity <Test>/);
});

test('classifyGmailSendError distinguishes disabled API, rate limits, and auth errors', () => {
  const disabled = classifyGmailSendError(403, {
    error: {
      status: 'PERMISSION_DENIED',
      message: 'Gmail API has not been used in project 123 before or it is disabled.',
      errors: [{ reason: 'accessNotConfigured' }],
    },
  });
  assert.equal(disabled.code, 'GMAIL_API_DISABLED');
  assert.equal(disabled.httpStatus, 502);

  const missingScope = classifyGmailSendError(403, {
    error: {
      status: 'PERMISSION_DENIED',
      message: 'Request had insufficient authentication scopes.',
      errors: [{ reason: 'insufficientPermissions' }],
    },
  });
  assert.equal(missingScope.code, 'GMAIL_REAUTH_REQUIRED');
  assert.equal(missingScope.httpStatus, 401);

  const expired = classifyGmailSendError(401, {
    error: { status: 'UNAUTHENTICATED', message: 'Invalid Credentials' },
  });
  assert.equal(expired.code, 'GMAIL_REAUTH_REQUIRED');
  assert.equal(expired.httpStatus, 401);

  const rateLimited = classifyGmailSendError(403, {
    error: {
      message: 'User-rate limit exceeded.',
      errors: [{ reason: 'userRateLimitExceeded' }],
    },
  });
  assert.equal(rateLimited.code, 'GMAIL_SEND_FAILED');
  assert.equal(rateLimited.httpStatus, 429);
});


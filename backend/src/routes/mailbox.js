import { Router } from 'express';
import { asyncHandler } from '../utils/asyncHandler.js';
import { validate, noQuery } from '../middleware/validate.js';
import { requireAuth } from '../middleware/requireAuth.js';
import { makeLimiter } from '../middleware/rateLimiters.js';
import {
  imapConnectBodySchema,
  syncBodySchema,
  listMessagesQuerySchema,
  externalIdParams,
  investigateBodySchema,
  pendingGrantBodySchema
} from '../validators/mailbox.js';
import * as mailbox from '../controllers/mailboxController.js';

/** Mounted by routes/index.js at /mailbox (architecture-and-contracts.md §4.8, docs/phase7/interfaces.md §2). */
export function mailboxRouter() {
  const r = Router();
  const gmailOn = mailbox.requireFeature('gmailOAuth');
  const encryptionOn = mailbox.requireFeature('mailboxEncryption');
  const authUrlLimiter = makeLimiter('gmailAuthUrl');
  const imapConnectLimiter = makeLimiter('imapConnect');
  const syncLimiter = makeLimiter('mailboxSync');
  const investigateLimiter = makeLimiter('investigate');

  r.get('/status', requireAuth, noQuery, asyncHandler(mailbox.status));
  r.get('/gmail/auth-url', requireAuth, noQuery, gmailOn, authUrlLimiter, asyncHandler(mailbox.gmailAuthUrl));
  // No Bearer: Google redirects the browser here. The user is identified only by the single-use state,
  // and every outcome (including "unconfigured") is a redirect, never JSON. Its query stays
  // non-strict on purpose (Phase 8 A2): Google adds parameters (scope, authuser, prompt, ...).
  r.get('/gmail/callback', asyncHandler(mailbox.gmailCallback));
  // interfaces.md §2b (review H1): the callback only parks the grant; the signed-in user confirms it.
  const pendingBody = validate({ body: pendingGrantBodySchema });
  r.post('/gmail/pending', requireAuth, noQuery, gmailOn, authUrlLimiter, pendingBody, asyncHandler(mailbox.gmailPendingPreview));
  r.post('/gmail/confirm', requireAuth, noQuery, gmailOn, authUrlLimiter, pendingBody, asyncHandler(mailbox.gmailPendingConfirm));
  r.post('/gmail/discard', requireAuth, noQuery, gmailOn, authUrlLimiter, pendingBody, asyncHandler(mailbox.gmailPendingDiscard));
  r.post('/imap/connect', requireAuth, noQuery, encryptionOn, imapConnectLimiter, validate({ body: imapConnectBodySchema }), asyncHandler(mailbox.imapConnect));
  r.post('/sync', requireAuth, noQuery, encryptionOn, syncLimiter, validate({ body: syncBodySchema }), asyncHandler(mailbox.sync));
  r.get('/messages', requireAuth, encryptionOn, validate({ query: listMessagesQuerySchema }), asyncHandler(mailbox.listMessages));
  r.post(
    '/messages/:externalId/investigate',
    requireAuth,
    noQuery,
    encryptionOn,
    investigateLimiter,
    validate({ params: externalIdParams, body: investigateBodySchema }),
    asyncHandler(mailbox.investigate)
  );
  // Deliberately NOT behind the feature flag: a user can always delete their mailbox data,
  // even after the server keys were removed (the Google revoke is then skipped).
  r.delete('/', requireAuth, noQuery, asyncHandler(mailbox.disconnect));
  return r;
}

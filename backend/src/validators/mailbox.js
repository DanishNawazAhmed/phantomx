import { z } from 'zod';

export const FOLDERS = ['INBOX', 'SPAM'];

// Port is fixed: implicit TLS on 993 only (threat model T16). Anything else, e.g. 25 or 143, is a 400.
export const imapConnectBodySchema = z
  .object({
    host: z.string().trim().min(1).max(253),
    port: z.literal(993).default(993),
    username: z.string().trim().min(1).max(320),
    appPassword: z.string().min(1).max(256)
  })
  .strict();

export const syncBodySchema = z
  .object({
    folder: z.enum(FOLDERS).default('INBOX'),
    limit: z.coerce.number().int().min(1).max(50).default(20)
  })
  .strict();

export const listMessagesQuerySchema = z
  .object({
    folder: z.enum(FOLDERS).optional(),
    page: z.coerce.number().int().min(1).max(10000).default(1),
    limit: z.coerce.number().int().min(1).max(50).default(20)
  })
  .strict();

// Gmail ids are [A-Za-z0-9_-]; IMAP ids are `${uidValidity}:${uid}`.
export const externalIdParams = z
  .object({ externalId: z.string().regex(/^(?:[A-Za-z0-9_-]{1,128}|\d{1,20}:\d{1,20})$/, 'Invalid message id') })
  .strict();

export const investigateBodySchema = z
  .object({
    folder: z.enum(FOLDERS),
    externalLookupConsent: z.boolean()
  })
  .strict();

// interfaces.md §2b: the id from the callback fragment (32 random bytes, base64url = 43 chars).
export const pendingGrantBodySchema = z
  .object({ pendingId: z.string().min(1).max(64) })
  .strict();

// Google adds scope, authuser, prompt, hd, iss…, so this one schema tolerates extra keys and the
// controller reads only these three (bounded) values.
export const gmailCallbackQuerySchema = z.object({
  code: z.string().max(2048).optional(),
  state: z.string().max(256).optional(),
  error: z.string().max(128).optional()
});

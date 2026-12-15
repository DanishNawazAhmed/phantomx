import { z } from 'zod';
import { getEnv } from '../config/env.js';

/** JSON body for the preview endpoint: `{ rawEmail }`, bounded by MAX_EML_BYTES (chars >= bytes, so this is a safe ceiling). */
export function buildPreviewBodySchema() {
  const max = getEnv().MAX_EML_BYTES;
  return z.object({ rawEmail: z.string().min(1).max(max) }).strict();
}

/** "true"/"false" from multipart fields, or a real boolean from JSON. Missing means no consent. */
const consentFlag = z
  .union([z.boolean(), z.enum(['true', 'false']).transform((v) => v === 'true')])
  .default(false);

/**
 * POST /api/investigations body. With a multipart upload only `externalLookupConsent` is allowed
 * (the controller checks that either a file or rawEmail is present).
 */
export function buildCreateBodySchema() {
  const max = getEnv().MAX_EML_BYTES;
  return z
    .object({
      rawEmail: z.string().min(1).max(max).optional(),
      externalLookupConsent: consentFlag
    })
    .strict();
}

export const objectIdParams = z.object({ id: z.string().regex(/^[a-f0-9]{24}$/i, 'Invalid id') }).strict();

export const SORTS = { '-createdAt': { createdAt: -1 }, createdAt: { createdAt: 1 }, '-riskScore': { riskScore: -1, createdAt: -1 }, riskScore: { riskScore: 1, createdAt: -1 } };

export const listQuerySchema = z
  .object({
    page: z.coerce.number().int().min(1).max(10000).default(1),
    limit: z.coerce.number().int().min(1).max(100).default(20),
    riskLevel: z.enum(['low', 'moderate', 'high', 'critical']).optional(),
    feedbackLabel: z.enum(['confirmed_phishing', 'false_positive', 'legitimate', 'needs_investigation', 'unlabeled']).optional(),
    status: z.enum(['processing', 'completed', 'partial', 'failed']).optional(),
    q: z.string().trim().min(1).max(200).optional(),
    sort: z.enum(Object.keys(SORTS)).default('-createdAt')
  })
  .strict();

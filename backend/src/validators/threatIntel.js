import { z } from 'zod';
import { TI_PROVIDERS, TI_INDICATOR_TYPES, TI_VERDICTS } from '../models/ThreatIntelCache.js';

/** GET /threat-intel query (architecture-and-contracts.md §4.4). */
export const listThreatIntelQuerySchema = z
  .object({
    page: z.coerce.number().int().min(1).max(10000).default(1),
    limit: z.coerce.number().int().min(1).max(100).default(20),
    provider: z.enum(TI_PROVIDERS).optional(),
    verdict: z.enum(TI_VERDICTS).optional(),
    indicatorType: z.enum(TI_INDICATOR_TYPES).optional(),
    q: z.string().trim().min(1).max(200).optional()
  })
  .strict();

/** POST /threat-intel/lookup body. */
export const lookupBodySchema = z
  .object({
    indicator: z.string().trim().min(1).max(2048),
    indicatorType: z.enum(TI_INDICATOR_TYPES),
    providers: z
      .array(z.enum(TI_PROVIDERS))
      .min(1)
      .max(TI_PROVIDERS.length)
      .refine((a) => new Set(a).size === a.length, { message: 'providers must be unique' })
      .optional()
  })
  .strict();

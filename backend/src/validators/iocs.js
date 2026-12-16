import { z } from 'zod';
import { IOC_TYPES, REPUTATION_STATUSES } from '../models/Ioc.js';

const objectId = z.string().regex(/^[a-f0-9]{24}$/i, 'Invalid id');
const boolFlag = z.enum(['true', 'false']).transform((v) => v === 'true');

/** Filters shared by GET /iocs and GET /iocs/export (architecture-and-contracts.md §4.3). */
const filters = {
  type: z.enum(IOC_TYPES).optional(),
  reputationStatus: z.enum(REPUTATION_STATUSES).optional(),
  q: z.string().trim().min(1).max(200).optional(),
  investigationId: objectId.optional()
};

export const listIocsQuerySchema = z
  .object({
    page: z.coerce.number().int().min(1).max(10000).default(1),
    limit: z.coerce.number().int().min(1).max(100).default(20),
    ...filters
  })
  .strict();

export const exportIocsQuerySchema = z
  .object({
    format: z.enum(['json', 'csv']).default('csv'),
    defanged: boolFlag.default(true),
    ...filters
  })
  .strict();

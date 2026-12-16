import { z } from 'zod';

const objectId = z.string().regex(/^[a-f0-9]{24}$/i, 'Invalid id');

/** POST /api/reports */
export const createReportBodySchema = z.object({ investigationId: objectId }).strict();

/** GET /api/reports */
export const listReportsQuerySchema = z
  .object({
    page: z.coerce.number().int().min(1).max(10000).default(1),
    limit: z.coerce.number().int().min(1).max(100).default(20)
  })
  .strict();

/** /api/reports/:id[/pdf|/json] */
export const reportIdParams = z.object({ id: objectId }).strict();

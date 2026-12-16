import { z } from 'zod';

/** GET /api/metrics/dashboard query. */
export const dashboardQuerySchema = z
  .object({ days: z.coerce.number().int().min(1).max(365).default(30) })
  .strict();

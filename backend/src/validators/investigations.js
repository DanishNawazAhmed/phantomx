import { z } from 'zod';
import { getEnv } from '../config/env.js';

/** JSON body for the preview endpoint: `{ rawEmail }`, bounded by MAX_EML_BYTES (chars >= bytes, so this is a safe ceiling). */
export function buildPreviewBodySchema() {
  const max = getEnv().MAX_EML_BYTES;
  return z.object({ rawEmail: z.string().min(1).max(max) }).strict();
}

import { getEnv } from '../config/env.js';
import { parseEmail } from '../services/email/parseEmail.js';
import { buildPreview } from '../services/email/safePreview.js';

/** POST /api/investigations/preview: parse in memory, return a safe preview. Nothing is stored. */
export async function previewInvestigation(req, res) {
  const input = req.file ? req.file.buffer : req.valid.body.rawEmail;
  const parsed = await parseEmail(input, { maxBytes: getEnv().MAX_EML_BYTES });
  res.status(200).json(buildPreview(parsed));
}

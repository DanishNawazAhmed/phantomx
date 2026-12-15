// Test helper: runs the deterministic pipeline on one of Timmy's synthetic fixtures (no network).
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { parseEmail } from '../../../src/services/email/parseEmail.js';
import { analyzeAuth } from '../../../src/services/email/authForensics.js';
import { runRules } from '../../../src/services/detection/runRules.js';
import { extractIocs } from '../../../src/services/ioc/extractIocs.js';
import { mapMitre } from '../../../src/services/mitre/mapMitre.js';

const FIXTURES_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../fixtures');

export async function fixtureInput(name, { consent = true, baseScore = 42 } = {}) {
  const parsed = await parseEmail(readFileSync(path.join(FIXTURES_DIR, name)));
  const auth = analyzeAuth(parsed);
  const rules = runRules(parsed, auth);
  const iocs = extractIocs(parsed, auth);
  const threatIntel = [];
  const mitreMappings = mapMitre({ parsed, auth, rules, iocs, threatIntel });
  return { parsed, auth, rules, iocs, threatIntel, mitreMappings, baseScore, consent };
}

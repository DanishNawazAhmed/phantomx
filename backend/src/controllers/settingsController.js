import { getEnv } from '../config/env.js';
import { BANDS } from '../config/scoringDefaults.js';
import { User } from '../models/User.js';
import { notFound } from '../utils/httpError.js';
import { scoringDefaults, scoringOverrides, effectiveScoring } from '../services/scoring/settingsBounds.js';

/** Which server variables each integration needs. Names only, never values. */
const INTEGRATIONS = [
  { key: 'gemini', vars: ['GEMINI_API_KEY'], label: 'Google Gemini analysis and AI assistant' },
  { key: 'virustotal', vars: ['VT_API_KEY'], label: 'VirusTotal lookups' },
  { key: 'urlhaus', vars: ['URLHAUS_API_KEY'], label: 'URLhaus lookups' },
  { key: 'abuseipdb', vars: ['ABUSEIPDB_API_KEY'], label: 'AbuseIPDB lookups' },
  {
    key: 'gmailOAuth',
    vars: ['GOOGLE_CLIENT_ID', 'GOOGLE_CLIENT_SECRET', 'GOOGLE_REDIRECT_URI', 'MAILBOX_ENCRYPTION_KEY'],
    label: 'Gmail read-only mailbox connection'
  },
  { key: 'mailboxEncryption', vars: ['MAILBOX_ENCRYPTION_KEY'], label: 'Mailbox credential encryption (AES-256-GCM)' }
];

/** GET /api/settings/integrations: read-only configured flags. Key values are never read into the response. */
export async function getIntegrations(_req, res) {
  const { features } = getEnv();
  const integrations = INTEGRATIONS.map(({ key, vars, label }) => {
    const configured = Boolean(features[key]);
    return {
      key,
      configured,
      detail: configured ? `${label}: configured on the server` : `${label}: not configured (set ${vars.join(', ')} on the server)`
    };
  });
  res.json({ integrations, geminiModel: getEnv().GEMINI_MODEL });
}

async function loadUser(userId) {
  const user = await User.findById(userId);
  if (!user) throw notFound('User not found');
  return user;
}

/** GET /api/settings/scoring */
export async function getScoring(req, res) {
  const user = await loadUser(req.user.id);
  const scoring = user.settings?.scoring;
  res.json({ defaults: scoringDefaults(), overrides: scoringOverrides(scoring), effective: effectiveScoring(scoring) });
}

/**
 * PUT /api/settings/scoring. Applies to investigations created afterwards; existing investigations
 * keep the score they were given.
 */
export async function putScoring(req, res) {
  const body = req.valid.body;
  const $set = {};
  const $unset = {};
  if ('ruleWeights' in body) {
    if (body.ruleWeights === null || Object.keys(body.ruleWeights).length === 0) $unset['settings.scoring.ruleWeights'] = 1;
    else $set['settings.scoring.ruleWeights'] = body.ruleWeights;
  }
  if ('categoryCaps' in body) {
    if (body.categoryCaps === null || Object.keys(body.categoryCaps).length === 0) $unset['settings.scoring.categoryCaps'] = 1;
    else $set['settings.scoring.categoryCaps'] = body.categoryCaps;
  }
  if ('bands' in body) $set['settings.scoring.bands'] = body.bands ?? { ...BANDS };
  if ('aiModifierEnabled' in body) $set['settings.scoring.aiModifierEnabled'] = body.aiModifierEnabled ?? true;

  const update = {};
  if (Object.keys($set).length) update.$set = $set;
  if (Object.keys($unset).length) update.$unset = $unset;
  const user = await User.findOneAndUpdate({ _id: req.user.id }, update, { returnDocument: 'after', runValidators: true });
  if (!user) throw notFound('User not found');
  res.json({ effective: effectiveScoring(user.settings?.scoring) });
}

/** PUT /api/settings/preferences */
export async function putPreferences(req, res) {
  const user = await User.findOneAndUpdate(
    { _id: req.user.id },
    { $set: { 'settings.externalLookupDefault': req.valid.body.externalLookupDefault } },
    { returnDocument: 'after', runValidators: true }
  );
  if (!user) throw notFound('User not found');
  // Only the preference itself: scoring overrides are Mongoose Maps, which do not serialise to plain JSON here.
  res.json({ settings: { externalLookupDefault: user.settings.externalLookupDefault === true } });
}

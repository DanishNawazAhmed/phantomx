// MITRE ATT&CK (Enterprise) allowlist for Module H (docs/SPEC.md "MODULE H").
// Only these 8 techniques may ever be shown, stored or accepted from Gemini.
// Names follow SPEC.md exactly; tactics are the ATT&CK tactic each technique belongs to.

export const MITRE_TECHNIQUES = Object.freeze([
  Object.freeze({ techniqueId: 'T1566', name: 'Phishing', tactic: 'Initial Access' }),
  Object.freeze({ techniqueId: 'T1566.001', name: 'Spearphishing Attachment', tactic: 'Initial Access' }),
  Object.freeze({ techniqueId: 'T1566.002', name: 'Spearphishing Link', tactic: 'Initial Access' }),
  Object.freeze({ techniqueId: 'T1566.003', name: 'Spearphishing via Service', tactic: 'Initial Access' }),
  Object.freeze({ techniqueId: 'T1598', name: 'Phishing for Information', tactic: 'Reconnaissance' }),
  Object.freeze({ techniqueId: 'T1204.001', name: 'User Execution: Malicious Link', tactic: 'Execution' }),
  Object.freeze({ techniqueId: 'T1204.002', name: 'User Execution: Malicious File', tactic: 'Execution' }),
  Object.freeze({ techniqueId: 'T1656', name: 'Impersonation', tactic: 'Defense Evasion' })
]);

export const MITRE_ALLOWLIST = Object.freeze(MITRE_TECHNIQUES.map((t) => t.techniqueId));

const BY_ID = new Map(MITRE_TECHNIQUES.map((t) => [t.techniqueId, t]));

/** Technique metadata for an allowlisted ID, or null. Case-insensitive, trims spaces. */
export function getTechnique(id) {
  if (typeof id !== 'string') return null;
  return BY_ID.get(id.trim().toUpperCase()) ?? null;
}

export function isAllowedTechnique(id) {
  return getTechnique(id) !== null;
}

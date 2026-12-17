// Phase 8 Lane C: shared helpers for the end-to-end suites (not a test file itself).
// Synthetic data only. No test here talks to the network: blockNetwork() makes every fetch throw.
import { readFileSync } from 'node:fs';
import { expect, vi } from 'vitest';
import request from 'supertest';

export const FIXTURE_DIR = new URL('../fixtures/', import.meta.url);
export const PASSWORD = 'CorrectHorse42';

export const readFixture = (name) => readFileSync(new URL(name, FIXTURE_DIR));

/** Every outbound fetch fails loudly and is recorded, so a test can assert "zero network calls". */
export function blockNetwork() {
  const calls = [];
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (url) => {
    calls.push(String(url));
    throw new Error(`E2E: network call blocked (${url})`);
  });
  return calls;
}

export async function register(app, email, displayName = 'QA Analyst') {
  const res = await request(app).post('/api/auth/register').send({ email, password: PASSWORD, displayName });
  expect(res.status).toBe(201);
  return { token: res.body.token, id: res.body.user.id, email };
}

export const auth = (u) => ({ Authorization: `Bearer ${u.token}` });

/** Collects a binary body (PDF) into a Buffer. */
export const binary = (res, cb) => {
  const chunks = [];
  res.on('data', (c) => chunks.push(c));
  res.on('end', () => cb(null, Buffer.concat(chunks)));
};

/** Contract §4 error envelope: { error: { code, message, details? } }. */
export function expectError(res, status, code) {
  expect(res.status).toBe(status);
  expect(res.body).toHaveProperty('error');
  expect(typeof res.body.error.message).toBe('string');
  if (code) expect(res.body.error.code).toBe(code);
}

export const sortedKeys = (o) => Object.keys(o ?? {}).sort();

// Contract §4 / Phase 5–7 DTO key sets, as observed and agreed (extras are listed in qa-report.md).
export const INVESTIGATION_KEYS = [
  'aiAnalysis', 'authResults', 'createdAt', 'detections', 'email', 'externalLookupConsent', 'headers', 'id',
  'incidentId', 'iocs', 'mitreMappings', 'parseStatus', 'parseWarnings', 'riskLevel', 'riskScore',
  'scoreBreakdown', 'source', 'status', 'threatIntel', 'tiBudget', 'updatedAt'
];
export const IOC_KEYS = [
  'confidence', 'createdAt', 'defangedValue', 'evidence', 'id', 'investigationId', 'reputationStatus',
  'sourceLocation', 'type', 'updatedAt', 'value'
];
export const REPORT_DTO_KEYS = ['createdAt', 'generatedAt', 'id', 'incidentId', 'investigationId', 'report', 'riskLevel', 'updatedAt'];
export const REPORT_BODY_KEYS = [
  'aiSummary', 'authenticationTable', 'businessImpact', 'classification', 'confirmedEvidence', 'containmentSteps',
  'detectionFindings', 'disclaimers', 'emailMetadata', 'generatedAt', 'incidentId', 'investigationCreatedAt',
  'investigationStatus', 'iocs', 'mitreMappings', 'notice', 'remediationSteps', 'reportVersion', 'riskLevel',
  'riskScore', 'scoreBreakdown', 'suspectedActivity', 'threatIntelSummary', 'unavailableData'
];
export const TRIAGED_KEYS = [
  'authSummary', 'externalMessageId', 'folder', 'id', 'linkedInvestigationId', 'localDetections', 'localRiskLevel',
  'localRiskScore', 'receivedAt', 'sender', 'skippedReason', 'subject', 'syncedAt'
];
export const RISK_LEVELS = ['low', 'moderate', 'high', 'critical'];
export const INCIDENT_ID = /^PHX-\d{8}-[A-Z0-9]{6}$/;

// Phase 8 Lane C: mailbox end to end with the REAL investigation pipeline (no setPipelineForTests).
// imapflow, googleapis and DNS are the fakes from tests/helpers/mailboxFakes.js, and the fixture .eml
// files are the "inbox", so no test talks to an IMAP server, Google or the network.
//
// IMAP connect → sync → list → Deep Investigate → delete investigation (unlinks) → disconnect.
import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from 'vitest';
import request from 'supertest';
import { startDb, clearDb, stopDb } from '../helpers/db.js';
import { createApp } from '../../src/app.js';
import { User } from '../../src/models/User.js';
import { Investigation } from '../../src/models/Investigation.js';
import { Ioc } from '../../src/models/Ioc.js';
import { MailboxConnection } from '../../src/models/MailboxConnection.js';
import { TriagedMessage } from '../../src/models/TriagedMessage.js';
import { OAuthState } from '../../src/models/OAuthState.js';
import { PendingGmailGrant } from '../../src/models/PendingGmailGrant.js';
import {
  enableMailboxEnv, resetMailboxEnv, installFakeGoogle, installFakeImap, installFakeDns, restoreMailboxFakes,
  FAKE_REFRESH_TOKEN, FAKE_APP_PASSWORD, GMAIL_SCOPE, PUBLIC_IP
} from '../helpers/mailboxFakes.js';
import { readFixture, blockNetwork, register, auth, expectError, sortedKeys, TRIAGED_KEYS } from './_e2e.js';

const IMAP_BODY = { host: 'imap.example.com', port: 993, username: 'riley@example.com', appPassword: FAKE_APP_PASSWORD };
// uid → fixture. UIDVALIDITY of the fake INBOX is 777, so ids are `777:<uid>`.
const INBOX = ['phish-credential.eml', 'phish-attachment.eml', 'bec-wire.eml', 'legit-bank-alert.eml',
  'legit-newsletter.eml', 'malformed.eml', 'html-only.eml', 'injection.eml'];
const idOf = (name) => `777:${INBOX.indexOf(name) + 1}`;

let app;
let a;
let b;
let netCalls;

const api = {
  status: (u) => request(app).get('/api/mailbox/status').set(auth(u)),
  imapConnect: (u, body = IMAP_BODY) => request(app).post('/api/mailbox/imap/connect').set(auth(u)).send(body),
  sync: (u, body = {}) => request(app).post('/api/mailbox/sync').set(auth(u)).send(body),
  list: (u, query = {}) => request(app).get('/api/mailbox/messages').set(auth(u)).query(query),
  investigate: (u, id, body = { folder: 'INBOX', externalLookupConsent: false }) =>
    request(app).post(`/api/mailbox/messages/${encodeURIComponent(id)}/investigate`).set(auth(u)).send(body),
  disconnect: (u) => request(app).delete('/api/mailbox').set(auth(u))
};

beforeAll(async () => {
  await startDb();
  await Promise.all([User.init(), Investigation.init(), Ioc.init(), MailboxConnection.init(), TriagedMessage.init(), OAuthState.init(), PendingGmailGrant.init()]);
});
afterAll(stopDb);
beforeEach(async () => {
  await clearDb();
  enableMailboxEnv();
  installFakeDns({ 'imap.example.com': [PUBLIC_IP] });
  netCalls = blockNetwork();
  app = createApp();
  a = await register(app, 'e2e-mailbox-a@example.test');
  b = await register(app, 'e2e-mailbox-b@example.test');
});
afterEach(() => {
  expect(netCalls).toEqual([]);
  vi.restoreAllMocks();
  restoreMailboxFakes();
  resetMailboxEnv();
});

describe('IMAP, real pipeline, fixture inbox', () => {
  it('connect → sync → list → Deep Investigate → delete unlinks → disconnect', async () => {
    const imap = installFakeImap();
    imap.folders.INBOX.messages = INBOX.map((name, i) => ({ uid: i + 1, source: readFixture(name) }));

    // Connect: credentials are never echoed.
    const conn = await api.imapConnect(a);
    expect(conn.status).toBe(200);
    expect(conn.body.connection).toEqual({ provider: 'imap', emailAddress: 'riley@example.com', status: 'connected', lastSyncedAt: null });
    expect(JSON.stringify(conn.body)).not.toContain(FAKE_APP_PASSWORD);
    expect((await api.status(a)).body).toMatchObject({ configured: { gmail: true, imap: true }, connection: { provider: 'imap', status: 'connected' } });

    // Sync: every fixture is triaged locally, read-only.
    const sync = await api.sync(a, { folder: 'INBOX' });
    expect(sync.status).toBe(200);
    expect(sortedKeys(sync.body)).toEqual(['failed', 'items', 'synced']);
    expect(sync.body).toMatchObject({ synced: INBOX.length, failed: 0 });
    expect(imap.locks.every((l) => l.options.readOnly === true)).toBe(true);
    for (const item of sync.body.items) expect(sortedKeys(item)).toEqual(TRIAGED_KEYS);
    expect((await api.status(a)).body.connection.lastSyncedAt).not.toBeNull();

    // List: sorted by local risk, highest first; phishing ranks above the legitimate mail.
    const list = await api.list(a, { folder: 'INBOX', limit: 50 });
    expect(list.status).toBe(200);
    expect(list.body).toMatchObject({ page: 1, limit: 50, total: INBOX.length });
    const rows = list.body.items;
    const scores = rows.map((r) => r.localRiskScore ?? -1);
    expect(scores).toEqual([...scores].sort((x, y) => y - x));
    expect(rows[0].externalMessageId).toBe(idOf('phish-credential.eml'));
    const byId = Object.fromEntries(rows.map((r) => [r.externalMessageId, r]));
    const phish = byId[idOf('phish-credential.eml')];
    expect(phish).toMatchObject({ folder: 'INBOX', localRiskLevel: 'critical', skippedReason: null, linkedInvestigationId: null });
    // IMAP trusts Authentication-Results from mx1.example.com (same registrable domain as imap.example.com).
    expect(phish.authSummary).toEqual({ spf: 'fail', dkim: 'none', dmarc: 'fail' });
    for (const legit of ['legit-bank-alert.eml', 'legit-newsletter.eml']) {
      expect(byId[idOf(legit)].localRiskScore).toBeLessThan(phish.localRiskScore);
      expect(byId[idOf(legit)].localRiskLevel).toBe('low');
    }
    expectError(await api.list(a, { sort: 'x' }), 400, 'VALIDATION_ERROR');
    expect((await api.list(b)).body).toMatchObject({ items: [], total: 0 });

    // Deep Investigate: full pipeline on the stored message; repeat returns the same investigation.
    const deep = await api.investigate(a, phish.externalMessageId);
    expect(deep.status).toBe(201);
    const inv = deep.body.investigation;
    expect(inv).toMatchObject({ source: 'mailbox', status: 'completed', externalLookupConsent: false, riskLevel: 'critical' });
    expect(inv.detections.map((d) => d.ruleId)).toEqual(expect.arrayContaining(['R-IMP-001', 'R-URL-001', 'R-SE-001']));
    expect(inv.iocs.length).toBeGreaterThan(0);
    const again = await api.investigate(a, phish.externalMessageId);
    expect(again.status).toBe(200);
    expect(again.body.investigation.id).toBe(inv.id);
    expect(await Investigation.countDocuments({ userId: a.id })).toBe(1);
    expectError(await api.investigate(b, phish.externalMessageId), 404, 'NOT_FOUND');
    const linked = (await api.list(a, { limit: 50 })).body.items.find((r) => r.externalMessageId === phish.externalMessageId);
    expect(linked.linkedInvestigationId).toBe(inv.id);

    // The mailbox investigation is a normal investigation: report + IOCs work.
    expect((await request(app).post('/api/reports').set(auth(a)).send({ investigationId: inv.id })).status).toBe(201);
    expect((await request(app).get('/api/iocs').query({ investigationId: inv.id }).set(auth(a))).body.total).toBe(inv.iocs.length);

    // Deleting the investigation unlinks the triage row (the row itself stays).
    expect((await request(app).delete(`/api/investigations/${inv.id}`).set(auth(a))).status).toBe(204);
    const unlinked = (await api.list(a, { limit: 50 })).body.items.find((r) => r.externalMessageId === phish.externalMessageId);
    expect(unlinked.linkedInvestigationId).toBeNull();
    expect(await Ioc.countDocuments({ investigationId: inv.id })).toBe(0);

    // Disconnect: connection and queue are gone, only for this user.
    await api.imapConnect(b);
    await api.sync(b);
    const disc = await api.disconnect(a);
    expect(disc.status).toBe(204);
    expect((await api.status(a)).body.connection).toBeNull();
    expect(await TriagedMessage.countDocuments({ userId: a.id })).toBe(0);
    expect(await MailboxConnection.countDocuments({ userId: a.id })).toBe(0);
    expect(await TriagedMessage.countDocuments({ userId: b.id })).toBe(INBOX.length);
  });
});

describe('Gmail, real pipeline', () => {
  it('auth-url → callback → confirm → sync → Deep Investigate → disconnect revokes', async () => {
    const g = installFakeGoogle({ messages: { m1: { raw: readFixture('bec-wire.eml') }, m2: { raw: readFixture('legit-newsletter.eml') } } });
    const url = await request(app).get('/api/mailbox/gmail/auth-url').set(auth(a));
    expect(url.status).toBe(200);
    const state = new URL(url.body.url).searchParams.get('state');
    const cb = await request(app).get('/api/mailbox/gmail/callback').query({ code: 'synthetic-code', state, scope: GMAIL_SCOPE });
    expect(cb.status).toBe(302);
    const pendingId = new URLSearchParams(new URL(cb.headers.location).hash.slice(1)).get('pending');
    expect(pendingId).toBeTruthy();
    const confirm = await request(app).post('/api/mailbox/gmail/confirm').set(auth(a)).send({ pendingId });
    expect(confirm.status).toBe(200);
    expect(confirm.body.connection).toMatchObject({ provider: 'gmail', status: 'connected' });

    const sync = await api.sync(a, { folder: 'INBOX' });
    expect(sync.status).toBe(200);
    expect(sync.body).toMatchObject({ synced: 2, failed: 0 });
    const rows = (await api.list(a)).body.items;
    expect(rows.map((r) => r.externalMessageId)).toEqual(['m1', 'm2']); // BEC above the newsletter

    const deep = await api.investigate(a, 'm1');
    expect(deep.status).toBe(201);
    expect(deep.body.investigation).toMatchObject({ source: 'mailbox', status: 'completed', riskLevel: 'high' });

    const disc = await api.disconnect(a);
    expect(disc.status).toBe(204);
    expect(g.revoked).toEqual([FAKE_REFRESH_TOKEN]);
    expect((await api.status(a)).body.connection).toBeNull();
    // The investigation outlives the mailbox connection.
    expect((await request(app).get(`/api/investigations/${deep.body.investigation.id}`).set(auth(a))).status).toBe(200);
  });
});

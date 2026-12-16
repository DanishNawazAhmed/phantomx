import { describe, it, expect, afterEach } from 'vitest';
import { isBlockedAddress, resolvePublicHost } from '../../../src/services/mailbox/hostGuard.js';
import { installFakeDns, restoreMailboxFakes, PUBLIC_IP } from '../../helpers/mailboxFakes.js';

afterEach(restoreMailboxFakes);

describe('hostGuard.isBlockedAddress (T16)', () => {
  it.each([
    '127.0.0.1', '10.0.0.5', '172.16.3.4', '192.168.1.1', '169.254.169.254', '100.64.0.1', '0.0.0.0', '224.0.0.1', '255.255.255.255',
    '::1', '::', 'fc00::1', 'fd12:3456::1', 'fe80::1', 'ff02::1', '::ffff:127.0.0.1', '::ffff:10.0.0.1', '64:ff9b::a00:1', '2002:a00:1::1',
    'not-an-ip', ''
  ])('blocks %s', (address) => {
    expect(isBlockedAddress(address)).toBe(true);
  });

  it.each([PUBLIC_IP, '8.8.8.8', '2a00:1450:4001:80b::200e', '2001:4860:4860::8888'])('allows public %s', (address) => {
    expect(isBlockedAddress(address)).toBe(false);
  });
});

// Ghost L1: literals that slipped past the first version of the guard.
const L1_LITERALS = [
  '::7f00:1', '::127.0.0.1', '::ffff:0:7f00:1', '::ffff:0:a00:1',
  '198.18.0.1', '198.19.255.254', '192.0.0.10', '192.0.2.1', '198.51.100.7', '203.0.113.9', '192.88.99.1',
  '3fff::1', '5f00::1', '2001:2::1', '2001:10::1', '4000::1', 'e000::1'
];

describe('hostGuard special-purpose gaps (Ghost L1)', () => {
  it.each(L1_LITERALS)('blocks %s', (address) => {
    expect(isBlockedAddress(address)).toBe(true);
  });

  it.each(L1_LITERALS)('resolvePublicHost rejects %s with 400', async (host) => {
    installFakeDns({});
    await expect(resolvePublicHost(host)).rejects.toMatchObject({ status: 400, code: 'VALIDATION_ERROR' });
  });

  it('rejects a name that resolves to a special-purpose address', async () => {
    installFakeDns({ 'bench.example.com': ['198.18.0.1'], 'doc6.example.com': ['3fff::1'] });
    for (const host of ['bench.example.com', 'doc6.example.com']) {
      await expect(resolvePublicHost(host)).rejects.toMatchObject({ status: 400 });
    }
  });
});

describe('hostGuard.resolvePublicHost', () => {
  it('returns the vetted IP plus the host name for SNI', async () => {
    const calls = installFakeDns({ 'imap.example.com': [PUBLIC_IP] });
    await expect(resolvePublicHost(' IMAP.Example.com. ')).resolves.toEqual({ host: 'imap.example.com', address: PUBLIC_IP, servername: 'imap.example.com' });
    expect(calls).toEqual(['imap.example.com']);
  });

  it('accepts a public IP literal without DNS and without SNI', async () => {
    const calls = installFakeDns({});
    await expect(resolvePublicHost('8.8.8.8')).resolves.toEqual({ host: '8.8.8.8', address: '8.8.8.8', servername: undefined });
    expect(calls).toEqual([]);
  });

  it.each(['127.0.0.1', '169.254.169.254', '10.1.2.3', '::1', '[::1]', 'fe80::1', '127.1', '0x7f.0.0.1', '2130706433', 'localhost', 'mail.internal', 'printer.local'])(
    'rejects %s with 400',
    async (host) => {
      installFakeDns({});
      await expect(resolvePublicHost(host)).rejects.toMatchObject({ status: 400, code: 'VALIDATION_ERROR' });
    }
  );

  it('rejects a name resolving to a private address, or to a mix of public and private', async () => {
    installFakeDns({ 'evil.example.com': ['10.0.0.8'], 'mixed.example.com': [PUBLIC_IP, '169.254.169.254'], 'six.example.com': ['::1'] });
    for (const host of ['evil.example.com', 'mixed.example.com', 'six.example.com']) {
      await expect(resolvePublicHost(host)).rejects.toMatchObject({ status: 400 });
    }
  });

  it('rejects a name that does not resolve', async () => {
    installFakeDns({});
    await expect(resolvePublicHost('nowhere.example.com')).rejects.toMatchObject({ status: 400 });
  });
});

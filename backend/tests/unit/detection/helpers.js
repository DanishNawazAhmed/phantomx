// Synthetic ParsedEmail builders for rule tests. Domains use example.* names only.

export function parsedFixture(overrides = {}) {
  return {
    subject: 'Meeting notes',
    messageId: null,
    date: null,
    from: { name: 'Sam Example', address: 'sam@example.org', domain: 'example.org' },
    to: [],
    replyTo: null,
    returnPath: null,
    textBody: 'Hi, the notes are attached in the usual place.',
    htmlBody: null,
    urls: [],
    attachments: [],
    sizeBytes: 100,
    headers: { raw: [] },
    ...overrides
  };
}

export function addr(name, address) {
  return { name, address, domain: address.split('@')[1] };
}

export function url(href, extra = {}) {
  const domain = new URL(href).hostname;
  return { href, displayText: href, domain, mismatch: false, source: 'text', ...extra };
}

export function attachment(filename, extra = {}) {
  return { filename, contentType: 'application/octet-stream', size: 10, sha256: 'a'.repeat(64), ...extra };
}

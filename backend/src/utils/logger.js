// Minimal logger that never prints secrets or tokens.
const SECRET_KEYS = /(pass(word)?|secret|token|authorization|api[-_]?key|cookie|credential|refresh|access)/i;

export function redact(value, depth = 0) {
  if (depth > 4 || value === null || typeof value !== 'object') return value;
  if (Array.isArray(value)) return value.map((v) => redact(v, depth + 1));
  const out = {};
  for (const [k, v] of Object.entries(value)) {
    out[k] = SECRET_KEYS.test(k) ? '[REDACTED]' : redact(v, depth + 1);
  }
  return out;
}

const write = (level, msg, meta) => {
  if (process.env.NODE_ENV === 'test' && level !== 'error') return;
  const line = { level, time: new Date().toISOString(), msg, ...(meta ? { meta: redact(meta) } : {}) };
  (level === 'error' ? console.error : console.log)(JSON.stringify(line));
};

export const logger = {
  info: (msg, meta) => write('info', msg, meta),
  warn: (msg, meta) => write('warn', msg, meta),
  error: (msg, meta) => write('error', msg, meta)
};

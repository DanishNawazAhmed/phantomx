// Attachment rules R-ATT-001..007 (scoring-and-rules.md §5.4; R-ATT-007 added in Phase 8, finding D-03). Filename and extension only: content is not inspected.

const EXECUTABLE = new Set(['exe', 'scr', 'js', 'vbs', 'lnk', 'iso', 'bat', 'cmd', 'ps1', 'msi']);
const MACRO_OFFICE = new Set(['docm', 'xlsm', 'pptm', 'dotm', 'xltm']);

function partsOf(filename) {
  return String(filename ?? '').trim().toLowerCase().split('.');
}

function extensionOf(filename) {
  const parts = partsOf(filename);
  return parts.length > 1 ? parts[parts.length - 1] : '';
}

function byExtension(attachments, extensions) {
  return attachments.filter((a) => extensions.has(extensionOf(a.filename)));
}

function evidenceOf(matches, extra = () => ({})) {
  if (matches.length === 0) return null;
  const first = matches[0];
  return {
    filename: first.filename,
    extension: extensionOf(first.filename),
    sha256: first.sha256,
    sizeBytes: first.size,
    matchCount: matches.length,
    ...extra(first)
  };
}

export const attachmentRules = [
  {
    id: 'R-ATT-001',
    name: 'Executable, script, shortcut, or disk image',
    category: 'attachment',
    severity: 'high',
    description: 'The attachment can run code on the reader’s computer.',
    evaluate({ parsed }) {
      return evidenceOf(byExtension(parsed.attachments, EXECUTABLE));
    }
  },
  {
    id: 'R-ATT-002',
    name: 'HTML attachment',
    category: 'attachment',
    severity: 'medium',
    description: 'The attachment is a web page, which can host a fake login form.',
    evaluate({ parsed }) {
      return evidenceOf(byExtension(parsed.attachments, new Set(['html', 'htm'])));
    }
  },
  {
    id: 'R-ATT-003',
    name: 'Archive attachment (.zip)',
    category: 'attachment',
    severity: 'low',
    description: 'The attachment is a zip archive, which can hide other files.',
    evaluate({ parsed }) {
      return evidenceOf(byExtension(parsed.attachments, new Set(['zip'])));
    }
  },
  {
    id: 'R-ATT-004',
    name: 'Double extension ending in executable or script',
    category: 'attachment',
    severity: 'critical',
    description: 'The file name looks like a document but ends in a program extension, such as invoice.pdf.exe.',
    evaluate({ parsed }) {
      const matches = parsed.attachments.filter((a) => {
        const parts = partsOf(a.filename);
        if (parts.length < 3) return false;
        const last = parts[parts.length - 1];
        const previous = parts[parts.length - 2];
        return EXECUTABLE.has(last) && /^[a-z]{2,4}$/.test(previous);
      });
      return evidenceOf(matches, (a) => ({ extensions: partsOf(a.filename).slice(1) }));
    }
  },
  {
    id: 'R-ATT-005',
    name: 'Macro-enabled Office file',
    category: 'attachment',
    severity: 'high',
    description: 'The Office file can contain macros, which run code when it is opened. Only the extension is checked.',
    evaluate({ parsed }) {
      return evidenceOf(byExtension(parsed.attachments, MACRO_OFFICE));
    }
  },
  {
    id: 'R-ATT-006',
    name: 'Email MIME structure could not be fully parsed',
    category: 'attachment',
    severity: 'high',
    description: 'The message was too large or malformed for a full parse, so attachments may be hidden. Filenames came from a basic scan and have no hashes.',
    evaluate({ parsed }) {
      const warnings = Array.isArray(parsed.parseWarnings) ? parsed.parseWarnings : [];
      if (parsed.parseStatus !== 'partial' && warnings.length === 0) return null;
      const first = (parsed.attachments ?? [])[0];
      return {
        filename: first?.filename ?? null,
        extension: extensionOf(first?.filename),
        sha256: null,
        sizeBytes: null,
        matchCount: (parsed.attachments ?? []).length,
        parseStatus: parsed.parseStatus ?? 'partial',
        warnings: warnings.slice(0, 5)
      };
    }
  },
  {
    id: 'R-ATT-007',
    name: 'Unicode bidi override used to disguise a file name',
    category: 'attachment',
    severity: 'high',
    description: 'The file name contained hidden text-direction characters (for example a right-to-left override), a trick that makes "invoice[RLO]fdp.exe" display as "invoiceexe.pdf". The characters were removed; the name shown is the real one.',
    evaluate({ parsed }) {
      return evidenceOf((parsed.attachments ?? []).filter((a) => a?.hadBidiOverride === true), () => ({
        note: 'Unicode bidi override used to disguise text'
      }));
    }
  }
];

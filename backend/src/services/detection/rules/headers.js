// Header-mismatch rules R-HDR-001..002 (scoring-and-rules.md §5.2).
import { sameOrganisation } from '../domains.js';

export const headerRules = [
  {
    id: 'R-HDR-001',
    name: 'Reply-To differs from From',
    category: 'headerMismatch',
    severity: 'medium',
    description: 'Replies go to a different organisation than the visible sender.',
    evaluate({ parsed }) {
      const from = parsed.from;
      const replyTo = parsed.replyTo;
      if (!from || !replyTo) return null;
      if (sameOrganisation(from.domain, replyTo.domain)) return null;
      return { fromAddress: from.address, replyToAddress: replyTo.address };
    }
  },
  {
    id: 'R-HDR-002',
    name: 'Return-Path differs from From',
    category: 'headerMismatch',
    severity: 'medium',
    description: 'Bounce address belongs to a different organisation than the visible sender.',
    evaluate({ parsed }) {
      const from = parsed.from;
      const returnPath = parsed.returnPath;
      if (!from || !returnPath) return null;
      if (sameOrganisation(from.domain, returnPath.domain)) return null;
      return { fromAddress: from.address, returnPathAddress: returnPath.address };
    }
  }
];

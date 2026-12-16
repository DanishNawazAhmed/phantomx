// Per-sync byte budget (security review M1). A sync downloads at most this many message bytes in
// total; messages past the budget are recorded as skippedReason 'deferred' without being downloaded.
export const SYNC_BYTE_BUDGET = 25 * 1024 * 1024;

/**
 * @param {number} total bytes allowed for one sync
 * @returns {{ take(n: number): boolean, adjust(delta: number): void, readonly used: number }}
 *   take() reserves n bytes before a download (false = over budget, don't download);
 *   adjust() corrects the reservation once the real size is known.
 */
export function createByteBudget(total = SYNC_BYTE_BUDGET) {
  let used = 0;
  return {
    take(n) {
      const size = Math.max(0, Number(n) || 0);
      if (used + size > total) return false;
      used += size;
      return true;
    },
    adjust(delta) {
      used += Number(delta) || 0;
    },
    get used() {
      return used;
    }
  };
}

// Phase 8 A1: investigations stuck in `processing`.
//
// The pipeline runs inside the request (decision D10). If the serverless function is killed after the
// `processing` document was saved, nothing would ever finish it. There is no cron on Vercel Hobby, so
// the reads that show investigations (list, get, metrics) first run a lazy, per-user sweep:
//
//   status 'processing' AND createdAt older than PROCESSING_STALE_MINUTES → status 'failed',
//   failureReason 'timeout'
//
// - One atomic updateMany, scoped to the caller's own investigations only.
// - At most once a minute per user per instance (in-memory guard; another instance may sweep too,
//   which is harmless because the update is idempotent).
// - Never throws: a failed sweep is logged and the read continues.
// - A real pipeline cannot still be running at that age (its outer deadlines keep it under 60 s).
import mongoose from 'mongoose';
import { getEnv, PROCESSING_STALE_MINUTES_DEFAULT } from '../../config/env.js';
import { Investigation } from '../../models/Investigation.js';
import { logger } from '../../utils/logger.js';

export const STALE_FAILURE_REASON = 'timeout';
export const SWEEP_MIN_INTERVAL_MS = 60_000;
const MAX_TRACKED_USERS = 10_000; // bounds the guard's memory
const SWEEP_MAX_MS = 2000;

const lastSweepAt = new Map(); // userId -> time of the last sweep on this instance

function staleMinutes() {
  try {
    return getEnv().PROCESSING_STALE_MINUTES;
  } catch {
    return PROCESSING_STALE_MINUTES_DEFAULT;
  }
}

/**
 * Marks the user's stale `processing` investigations as failed/timeout.
 * Returns the number of documents changed, or 0 when skipped by the guard or on error.
 */
export async function sweepStaleInvestigations(userId, { now = Date.now() } = {}) {
  const key = String(userId ?? '');
  if (!mongoose.isValidObjectId(key)) return 0;
  const last = lastSweepAt.get(key);
  if (last !== undefined && now - last < SWEEP_MIN_INTERVAL_MS) return 0;
  if (lastSweepAt.size >= MAX_TRACKED_USERS) lastSweepAt.clear();
  lastSweepAt.set(key, now);

  const cutoff = new Date(now - staleMinutes() * 60_000);
  try {
    // sanitizeFilter is on: the operator is built here from a constant and a server-side date.
    const { modifiedCount } = await Investigation.updateMany(
      { userId: key, status: 'processing', createdAt: mongoose.trusted({ $lt: cutoff }) },
      { $set: { status: 'failed', failureReason: STALE_FAILURE_REASON } },
      { maxTimeMS: SWEEP_MAX_MS }
    );
    if (modifiedCount) logger.warn('stale investigations marked failed', { userId: key, count: modifiedCount, reason: STALE_FAILURE_REASON });
    return modifiedCount;
  } catch (err) {
    lastSweepAt.delete(key); // try again on the next read
    logger.warn('stale investigation sweep failed', { userId: key, name: err?.name });
    return 0;
  }
}

/** Test helper: forget when each user was last swept. */
export function resetSweepGuard() {
  lastSweepAt.clear();
}

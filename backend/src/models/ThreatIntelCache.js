import mongoose from 'mongoose';

/**
 * Global threat-intel cache (architecture-and-contracts.md §3.4).
 * One row per { provider, indicatorType, indicator }; MongoDB removes rows
 * 6 hours after checkedAt (TTL index). Only 'ok' and 'not_found' results are
 * written (services/threat-intelligence/cache.js); rate_limited, unavailable,
 * unconfigured and error are never cached. Errors are never 'clean'.
 */
export const TI_PROVIDERS = Object.freeze(['virustotal', 'urlhaus', 'abuseipdb']);
export const TI_INDICATOR_TYPES = Object.freeze(['url', 'domain', 'ipv4', 'sha256']);
export const TI_STATUSES = Object.freeze(['ok', 'not_found', 'rate_limited', 'unavailable', 'unconfigured', 'error']);
export const TI_VERDICTS = Object.freeze(['malicious', 'suspicious', 'clean', 'unknown']);
export const TI_CACHE_TTL_SECONDS = 21600;

const threatIntelCacheSchema = new mongoose.Schema(
  {
    provider: { type: String, enum: TI_PROVIDERS, required: true },
    indicator: { type: String, required: true, maxlength: 2048 }, // sanitized URL / domain / ip / sha256
    indicatorType: { type: String, enum: TI_INDICATOR_TYPES, required: true },
    status: { type: String, enum: TI_STATUSES, required: true },
    verdict: { type: String, enum: TI_VERDICTS, required: true, default: 'unknown' },
    stats: { type: mongoose.Schema.Types.Mixed, default: {} },
    checkedAt: { type: Date, default: Date.now, expires: TI_CACHE_TTL_SECONDS }
  },
  { versionKey: false, minimize: false }
);

threatIntelCacheSchema.index({ provider: 1, indicatorType: 1, indicator: 1 }, { unique: true });

export const ThreatIntelCache =
  mongoose.models.ThreatIntelCache || mongoose.model('ThreatIntelCache', threatIntelCacheSchema);

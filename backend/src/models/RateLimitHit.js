import mongoose from 'mongoose';

// Backing store for express-rate-limit on serverless (instances share no memory).
const rateLimitHitSchema = new mongoose.Schema(
  {
    _id: { type: String },
    hits: { type: Number, default: 0 },
    resetAt: { type: Date, expires: 0 }
  },
  { versionKey: false }
);

export const RateLimitHit = mongoose.models.RateLimitHit || mongoose.model('RateLimitHit', rateLimitHitSchema);

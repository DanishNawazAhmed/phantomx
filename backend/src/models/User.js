import mongoose from 'mongoose';
import { applyToJSON } from './plugins.js';

const scoringSchema = new mongoose.Schema(
  {
    categoryCaps: { type: Map, of: Number, default: undefined },
    ruleWeights: { type: Map, of: Number, default: undefined },
    bands: {
      low: { type: Number, default: 19 },
      moderate: { type: Number, default: 39 },
      high: { type: Number, default: 69 }
    },
    aiModifierEnabled: { type: Boolean, default: true }
  },
  { _id: false }
);

const userSchema = new mongoose.Schema(
  {
    email: { type: String, required: true, unique: true, lowercase: true, trim: true, maxlength: 254 },
    passwordHash: { type: String, required: true, select: false },
    displayName: { type: String, required: true, trim: true, maxlength: 80 },
    settings: {
      externalLookupDefault: { type: Boolean, default: false },
      scoring: { type: scoringSchema, default: () => ({}) }
    }
  },
  { timestamps: true }
);

applyToJSON(userSchema);
userSchema.set('toJSON', {
  ...userSchema.get('toJSON'),
  transform: (_doc, ret) => {
    ret.id = String(ret._id);
    delete ret._id;
    delete ret.passwordHash;
    return ret;
  }
});

export const User = mongoose.models.User || mongoose.model('User', userSchema);

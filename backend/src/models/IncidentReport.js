import mongoose from 'mongoose';
import { applyToJSON } from './plugins.js';

const { Schema } = mongoose;

/**
 * Module J: generated SOC incident report (architecture-and-contracts.md §3.5).
 * One report per investigation; POST /api/reports regenerates it in place.
 * `report` is the JSON export body built by services/reports/buildReport.js.
 */
const incidentReportSchema = new Schema(
  {
    userId: { type: Schema.Types.ObjectId, ref: 'User', required: true, index: true },
    investigationId: { type: Schema.Types.ObjectId, ref: 'Investigation', required: true },
    incidentId: { type: String, required: true },
    riskLevel: String,
    generatedAt: { type: Date, required: true },
    report: { type: Schema.Types.Mixed, required: true }
  },
  { timestamps: true, minimize: false }
);

incidentReportSchema.index({ userId: 1, investigationId: 1 }, { unique: true });
incidentReportSchema.index({ userId: 1, generatedAt: -1 });

applyToJSON(incidentReportSchema);

export const IncidentReport = mongoose.models.IncidentReport || mongoose.model('IncidentReport', incidentReportSchema);

import multer from 'multer';
import path from 'node:path';
import { getEnv } from '../config/env.js';
import { HttpError } from '../utils/httpError.js';

const ACCEPTED_MIME = new Set(['message/rfc822', 'application/octet-stream', 'text/plain']);

/**
 * Single-file .eml upload held in memory only (no disk writes).
 * Only multipart requests are parsed; JSON requests pass straight through.
 * Call the factory when building the router so env is read at app creation, not at import.
 */
export function emlUploadMiddleware() {
  const upload = multer({
    storage: multer.memoryStorage(),
    limits: { fileSize: getEnv().MAX_EML_BYTES, files: 1, fields: 10 },
    fileFilter: (_req, file, cb) => {
      const ext = path.extname(file.originalname ?? '').toLowerCase();
      if (ext !== '.eml' || !ACCEPTED_MIME.has(file.mimetype)) {
        return cb(new HttpError(400, 'UNSUPPORTED_EMAIL', 'Upload a .eml file'));
      }
      cb(null, true);
    }
  }).single('file');

  return (req, res, next) => {
    if (!req.is('multipart/form-data')) return next();
    upload(req, res, (err) => {
      if (!err) return next();
      if (err.code === 'LIMIT_FILE_SIZE') {
        return next(new HttpError(413, 'PAYLOAD_TOO_LARGE', 'Payload exceeds the allowed size'));
      }
      if (err instanceof multer.MulterError) {
        return next(new HttpError(400, 'VALIDATION_ERROR', 'Invalid upload', [{ path: ['file'], message: err.message }]));
      }
      if (err instanceof HttpError) return next(err);
      // Busboy parse errors ("Unexpected end of form", "Malformed part header", missing boundary)
      // are plain Errors: report them as a client error, not a logged 500, and do not echo them.
      next(new HttpError(400, 'VALIDATION_ERROR', 'Malformed multipart upload'));
    });
  };
}

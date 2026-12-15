// Local convenience: run the API against a throwaway in-memory MongoDB
// (no Atlas account needed). Data is lost when the process stops.
import { MongoMemoryServer } from 'mongodb-memory-server';
import crypto from 'node:crypto';

const mongo = await MongoMemoryServer.create();
process.env.MONGODB_URI = mongo.getUri('phantomx');
process.env.JWT_SECRET ??= crypto.randomBytes(32).toString('hex');
console.log('In-memory MongoDB started (data is temporary).');
await import('../src/server.js');

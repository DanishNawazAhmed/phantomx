import { MongoMemoryServer } from 'mongodb-memory-server';
import mongoose from 'mongoose';
import { connectDb, disconnectDb } from '../../src/config/db.js';

let mongo;

export async function startDb() {
  mongo = await MongoMemoryServer.create();
  await connectDb(mongo.getUri('phantomx-test'));
}

export async function clearDb() {
  const { collections } = mongoose.connection;
  await Promise.all(Object.values(collections).map((c) => c.deleteMany({})));
}

export async function stopDb() {
  await disconnectDb();
  await mongo?.stop();
}

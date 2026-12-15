import mongoose from 'mongoose';

mongoose.set('sanitizeFilter', true);
mongoose.set('strictQuery', true);

// Reuse one connection across warm serverless invocations.
const state = (globalThis.__phantomxMongo ??= { conn: null, promise: null });

export async function connectDb(uri) {
  if (state.conn && mongoose.connection.readyState === 1) return state.conn;
  if (!state.promise) {
    state.promise = mongoose
      .connect(uri, { serverSelectionTimeoutMS: 8000, maxPoolSize: 5 })
      .then((m) => {
        state.conn = m;
        return m;
      })
      .catch((err) => {
        state.promise = null;
        throw err;
      });
  }
  return state.promise;
}

export async function disconnectDb() {
  await mongoose.disconnect();
  state.conn = null;
  state.promise = null;
}

export function dbStatus() {
  return mongoose.connection.readyState === 1 ? 'up' : 'down';
}

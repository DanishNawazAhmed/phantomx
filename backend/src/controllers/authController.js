import bcrypt from 'bcryptjs';
import { User } from '../models/User.js';
import { signToken } from '../middleware/requireAuth.js';
import { HttpError, conflict, unauthorized } from '../utils/httpError.js';
import { stripBidi } from '../utils/bidi.js';

const BCRYPT_COST = 12;
// Compared against when the email is unknown, so login timing does not reveal accounts.
const DUMMY_HASH = bcrypt.hashSync('phantomx-timing-equalizer', BCRYPT_COST);

// displayName: bidi controls are stripped at register (Phase 8 A8); stripping here also covers older accounts.
const publicUser = (u) => ({ id: String(u._id), email: u.email, displayName: stripBidi(u.displayName) });

export async function register(req, res) {
  const { email, password, displayName } = req.valid.body;
  if (await User.exists({ email })) throw conflict('EMAIL_TAKEN', 'An account with this email already exists');
  const passwordHash = await bcrypt.hash(password, BCRYPT_COST);
  let user;
  try {
    user = await User.create({ email, passwordHash, displayName });
  } catch (err) {
    if (err?.code === 11000) throw conflict('EMAIL_TAKEN', 'An account with this email already exists');
    throw err;
  }
  res.status(201).json({ token: signToken(user._id), user: publicUser(user) });
}

export async function login(req, res) {
  const { email, password } = req.valid.body;
  const user = await User.findOne({ email }).select('+passwordHash');
  const ok = await bcrypt.compare(password, user?.passwordHash ?? DUMMY_HASH);
  if (!user || !ok) throw unauthorized('Invalid email or password');
  res.json({ token: signToken(user._id), user: publicUser(user) });
}

export async function me(req, res) {
  const user = await User.findById(req.user.id);
  if (!user) throw new HttpError(401, 'UNAUTHORIZED', 'Invalid token');
  res.json({ user: { ...publicUser(user), settings: user.toJSON().settings } });
}

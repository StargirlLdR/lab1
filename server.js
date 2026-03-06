const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const rateLimit = require('express-rate-limit');
const crypto = require('crypto');

const app = express();
app.use(express.json());

const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'your-secret-key-change-in-production';
const JWT_EXPIRES_IN = '15m';

let users = [];
let nextId = 1;

const activeSessions = {};

const resetTokens = {};

(async () => {
  const adminPassword = await bcrypt.hash('admin123', 10);
  const moderatorPassword = await bcrypt.hash('mod123', 10);
  const userPassword = await bcrypt.hash('user123', 10);

  users.push({
    id: nextId++,
    username: 'admin',
    passwordHash: adminPassword,
    role: 'admin',
    lastLogin: null
  });
  users.push({
    id: nextId++,
    username: 'moderator',
    passwordHash: moderatorPassword,
    role: 'moderator',
    lastLogin: null
  });
  users.push({
    id: nextId++,
    username: 'user',
    passwordHash: userPassword,
    role: 'user',
    lastLogin: null
  });
  console.log('Test users created: admin/admin123, moderator/mod123, user/user123');
})();

const findUserByUsername = (username) => users.find(u => u.username === username);
const findUserById = (id) => users.find(u => u.id === id);

const authenticate = (req, res, next) => {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'No token provided' });
  }

  const token = authHeader.split(' ')[1];
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const user = findUserById(decoded.userId);
    if (!user) {
      return res.status(401).json({ error: 'User not found' });
    }

    const currentJti = activeSessions[user.id];
    if (!currentJti || decoded.jti !== currentJti) {
      return res.status(401).json({ error: 'Session expired or parallel session detected' });
    }

    req.user = user;
    next();
  } catch (err) {
    if (err.name === 'TokenExpiredError') {
      return res.status(401).json({ error: 'Token expired' });
    }
    return res.status(401).json({ error: 'Invalid token' });
  }
};

const authorize = (...roles) => {
  return (req, res, next) => {
    if (!req.user) {
      return res.status(401).json({ error: 'Unauthorized' });
    }
    if (!roles.includes(req.user.role)) {
      return res.status(403).json({ error: 'Forbidden: insufficient rights' });
    }
    next();
  };
};

const loginLimiter = rateLimit({
  windowMs: 60 * 1000, 
  max: 3,
  handler: (req, res) => {
    res.status(429).json({ error: 'Too many login attempts. Try again later.' });
  },
  standardHeaders: true,
  legacyHeaders: false,
  keyGenerator: (req) => req.body.username || req.ip 
});

app.post('/register', async (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) {
    return res.status(400).json({ error: 'Username and password required' });
  }

  const existingUser = findUserByUsername(username);
  if (existingUser) {
    return res.status(409).json({ error: 'Username already exists' });
  }

  try {
    const passwordHash = await bcrypt.hash(password, 10);
    const newUser = {
      id: nextId++,
      username,
      passwordHash,
      role: 'user', 
      lastLogin: null
    };
    users.push(newUser);

    const { passwordHash: _, ...userWithoutHash } = newUser;
    res.status(201).json(userWithoutHash);
  } catch (error) {
    console.error('Registration error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});


app.post('/login', loginLimiter, async (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) {
    return res.status(400).json({ error: 'Username and password required' });
  }

  const user = findUserByUsername(username);

  const logEntry = {
    timestamp: new Date().toISOString(),
    username,
    success: false,
    reason: 'Invalid credentials'
  };

  if (!user) {
    console.log(JSON.stringify(logEntry));
    return res.status(401).json({ error: 'Invalid credentials' });
  }

  const validPassword = await bcrypt.compare(password, user.passwordHash);
  if (!validPassword) {
    console.log(JSON.stringify(logEntry));
    return res.status(401).json({ error: 'Invalid credentials' });
  }

  user.lastLogin = new Date();

  const jti = crypto.randomBytes(16).toString('hex');
  activeSessions[user.id] = jti;

  const token = jwt.sign(
    {
      userId: user.id,
      role: user.role,
      jti: jti
    },
    JWT_SECRET,
    { expiresIn: JWT_EXPIRES_IN }
  );

  logEntry.success = true;
  delete logEntry.reason;
  console.log(JSON.stringify(logEntry));

  res.json({ token });
});

app.post('/refresh', authenticate, (req, res) => {
  const user = req.user;

  const newJti = crypto.randomBytes(16).toString('hex');
  activeSessions[user.id] = newJti;

  const newToken = jwt.sign(
    {
      userId: user.id,
      role: user.role,
      jti: newJti
    },
    JWT_SECRET,
    { expiresIn: JWT_EXPIRES_IN }
  );

  res.json({ token: newToken });
});

app.get('/profile', authenticate, (req, res) => {
  const { passwordHash, ...userWithoutHash } = req.user;
  res.json(userWithoutHash);
});

app.get('/moderator', authenticate, authorize('moderator', 'admin'), (req, res) => {
  res.json({ message: 'Welcome, moderator or admin!' });
});

app.get('/admin', authenticate, authorize('admin'), (req, res) => {
  res.json({ message: 'Welcome, admin!' });
});


app.post('/forgot-password', async (req, res) => {
  const { username } = req.body;
  if (!username) {
    return res.status(400).json({ error: 'Username required' });
  }

  const user = findUserByUsername(username);
  if (!user) {
    return res.json({ message: 'If the user exists, a reset token has been generated.' });
  }

  const resetToken = crypto.randomBytes(32).toString('hex');
  const expires = Date.now() + 15 * 60 * 1000; 

  resetTokens[resetToken] = {
    userId: user.id,
    expires
  };

  res.json({
    message: 'Reset token generated (in real app sent via email)',
    resetToken 
  });
});

app.post('/reset-password', async (req, res) => {
  const { token, newPassword } = req.body;
  if (!token || !newPassword) {
    return res.status(400).json({ error: 'Token and new password required' });
  }

  const resetData = resetTokens[token];
  if (!resetData) {
    return res.status(400).json({ error: 'Invalid or expired token' });
  }

  if (Date.now() > resetData.expires) {
    delete resetTokens[token];
    return res.status(400).json({ error: 'Token expired' });
  }

  const user = findUserById(resetData.userId);
  if (!user) {
    return res.status(400).json({ error: 'User not found' });
  }

  user.passwordHash = await bcrypt.hash(newPassword, 10);

  delete activeSessions[user.id];

  delete resetTokens[token];

  res.json({ message: 'Password successfully reset' });
});

app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});
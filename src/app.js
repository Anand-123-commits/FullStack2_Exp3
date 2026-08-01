const express = require('express');
const dotenv = require('dotenv');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');

dotenv.config();

const app = express();
app.use(express.json());

const users = new Map();
const JWT_SECRET = process.env.JWT_SECRET || 'dev_secret';

function createToken(user) {
  return jwt.sign(
    { id: user.id, username: user.username, role: user.role },
    JWT_SECRET,
    { expiresIn: '1h' }
  );
}

function authenticateToken(req, res, next) {
  const authHeader = req.headers.authorization;
  const token = authHeader && authHeader.startsWith('Bearer ') ? authHeader.split(' ')[1] : null;

  if (!token) {
    return res.status(401).json({ error: 'Access token required' });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    req.user = decoded;
    return next();
  } catch (error) {
    return res.status(401).json({ error: 'Invalid or expired token' });
  }
}

function authorizeRole(...allowedRoles) {
  return (req, res, next) => {
    if (!req.user || !allowedRoles.includes(req.user.role)) {
      return res.status(403).json({ error: 'Forbidden: admin role required' });
    }
    return next();
  };
}

app.post('/api/auth/register', async (req, res) => {
  const { username, password, role = 'user' } = req.body;

  if (!username || !password) {
    return res.status(400).json({ error: 'Username and password are required' });
  }

  if (users.has(username)) {
    return res.status(409).json({ error: 'User already exists' });
  }

  const hashedPassword = await bcrypt.hash(password, 10);
  const user = { id: Date.now(), username, password: hashedPassword, role };
  users.set(username, user);

  const token = createToken(user);

  return res.status(201).json({
    token,
    user: { id: user.id, username: user.username, role: user.role }
  });
});

app.post('/api/auth/login', async (req, res) => {
  const { username, password } = req.body;
  const user = users.get(username);

  if (!user) {
    return res.status(401).json({ error: 'Invalid username or password' });
  }

  const isPasswordValid = await bcrypt.compare(password, user.password);
  if (!isPasswordValid) {
    return res.status(401).json({ error: 'Invalid username or password' });
  }

  const token = createToken(user);
  return res.json({ token, user: { id: user.id, username: user.username, role: user.role } });
});

app.get('/api/profile', authenticateToken, (req, res) => {
  const user = users.get(req.user.username);
  if (!user) {
    return res.status(404).json({ error: 'User not found' });
  }

  return res.json({ id: user.id, username: user.username, role: user.role });
});

app.get('/api/admin/users', authenticateToken, authorizeRole('admin'), (req, res) => {
  const list = [...users.values()].map(({ id, username, role }) => ({ id, username, role }));
  return res.json({ users: list });
});

app.get('/', (req, res) => {
  res.json({
    message: 'JWT RBAC API is running',
    endpoints: {
      health: '/api/health',
      register: 'POST /api/auth/register',
      login: 'POST /api/auth/login',
      profile: 'GET /api/profile',
      adminUsers: 'GET /api/admin/users'
    }
  });
});

app.get('/api/health', (req, res) => {
  res.json({ status: 'ok' });
});

module.exports = { app, users, createToken, authenticateToken, authorizeRole };

const test = require('node:test');
const assert = require('node:assert/strict');
const request = require('supertest');

const { app } = require('../src/app');

test('registers a new user and returns a token', async () => {
  const res = await request(app)
    .post('/api/auth/register')
    .send({ username: 'alice', password: 'Password123!', role: 'user' });

  assert.equal(res.status, 201);
  assert.ok(res.body.token);
  assert.equal(res.body.user.username, 'alice');
  assert.equal(res.body.user.role, 'user');
});

test('logs in an existing user and allows access to a protected route', async () => {
  await request(app)
    .post('/api/auth/register')
    .send({ username: 'bob', password: 'Password123!', role: 'user' });

  const loginRes = await request(app)
    .post('/api/auth/login')
    .send({ username: 'bob', password: 'Password123!' });

  assert.equal(loginRes.status, 200);
  assert.ok(loginRes.body.token);

  const profileRes = await request(app)
    .get('/api/profile')
    .set('Authorization', `Bearer ${loginRes.body.token}`);

  assert.equal(profileRes.status, 200);
  assert.equal(profileRes.body.username, 'bob');
});

test('blocks access to admin-only routes for non-admin users', async () => {
  const userRes = await request(app)
    .post('/api/auth/register')
    .send({ username: 'charlie', password: 'Password123!', role: 'user' });

  const adminRes = await request(app)
    .get('/api/admin/users')
    .set('Authorization', `Bearer ${userRes.body.token}`);

  assert.equal(adminRes.status, 403);
  assert.equal(adminRes.body.error, 'Forbidden: admin role required');
});

test('rejects invalid credentials', async () => {
  await request(app)
    .post('/api/auth/register')
    .send({ username: 'dana', password: 'Password123!', role: 'user' });

  const res = await request(app)
    .post('/api/auth/login')
    .send({ username: 'dana', password: 'wrongpass' });

  assert.equal(res.status, 401);
  assert.equal(res.body.error, 'Invalid username or password');
});

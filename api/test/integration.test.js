'use strict';

const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const jwt = require('jsonwebtoken');
const { createApp } = require('../server');

const SECRET = 'test-only-secret-not-for-production-123456';

let server, base;
let plazasLibres = 14;
let rollbackRealizado = false;
let commitRealizado = false;

const db = {
  query: async () => [[
    { id: 1, nombre: 'Yoga', aforo: 22, plazas_libres: plazasLibres }
  ]],

  getConnection: async () => ({
    beginTransaction: async () => {},
    rollback: async () => { rollbackRealizado = true; },
    commit: async () => { commitRealizado = true; },
    release: () => {},

    query: async (sql) => {
      if (sql.includes('SELECT id FROM clases')) {
        return [[{ id: 1 }]];
      }

      if (sql.includes('SELECT id FROM reservas')) {
        return [[{ id: 2 }]];
      }

      throw new Error('Consulta SQL inesperada en test: ' + sql);
    }
  })
};

before(async () => {
  server = await new Promise(resolve => {
    const s = createApp(db, { JWT_SECRET: SECRET }).listen(0, '127.0.0.1', () => resolve(s));
  });

  base = 'http://127.0.0.1:' + server.address().port;
});

after(async () => {
  await new Promise(resolve => server.close(resolve));
});

test('Health endpoint', async () => {
  const r = await fetch(base + '/api/salud');
  assert.equal(r.status, 200);
  assert.equal((await r.json()).ok, true);
});

test('Classes endpoint', async () => {
  const r = await fetch(base + '/api/clases');
  assert.equal(r.status, 200);
  assert.equal((await r.json())[0].nombre, 'Yoga');
});

test('Missing registration fields', async () => {
  const r = await fetch(base + '/api/registro', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({})
  });
  assert.equal(r.status, 400);
});

test('Unknown route', async () => {
  const r = await fetch(base + '/api/inexistente');
  assert.equal(r.status, 404);
});

test('Duplicate reservation returns 409 without reducing available places', async () => {
  plazasLibres = 14;
  rollbackRealizado = false;
  commitRealizado = false;

  const token = jwt.sign(
    { sub: 1, role: 'cliente' },
    SECRET,
    { expiresIn: '5m' }
  );

  const r = await fetch(base + '/api/reservar', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: 'Bearer ' + token
    },
    body: JSON.stringify({ clase_id: 1 })
  });

  const body = await r.json();

  assert.equal(r.status, 409);
  assert.equal(body.error, 'Ya tienes una reserva para esta clase');
  assert.equal(plazasLibres, 14);
  assert.equal(rollbackRealizado, true);
  assert.equal(commitRealizado, false);
});

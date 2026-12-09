'use strict';

const express = require('express');
const jwt = require('jsonwebtoken');
const mysql = require('mysql2/promise');
const crypto = require('crypto');
const fs = require('node:fs');

function requiredEnv(name) {
  const value = process.env[name];
  if (!value || !value.trim()) {
    throw new Error(`Falta la variable ${name}`);
  }
  return value;
}

const JWT_SECRET = requiredEnv('ADMIN_JWT_SECRET');

if (JWT_SECRET.length < 32) {
  throw new Error('ADMIN_JWT_SECRET demasiado corto');
}

const app = express();

app.disable('x-powered-by');
app.use(express.json({ limit: '10kb' }));

const db = mysql.createPool({
  host: '127.0.0.1',
  user: requiredEnv('ADMIN_DB_USER'),
  password: requiredEnv('ADMIN_DB_PASSWORD'),
  database: 'gymnebula',
  serverPublicKey: fs.readFileSync(
    '/etc/gymnebula-public/mysql-public-key.pem',
    'utf8'
  ),
  allowPublicKeyRetrieval: false
});

function authAdmin(req, res, next) {
  const h = req.headers.authorization || '';

  if (!h.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Falta el token' });
  }

  try {
    const payload = jwt.verify(h.slice(7), JWT_SECRET, {
      algorithms: ['HS256'],
      audience: 'gymnebula-admin'
    });

    if (payload.role !== 'admin') {
      return res.status(403).json({ error: 'Requiere administrador' });
    }

    req.user = payload;
    next();
  } catch {
    return res.status(401).json({ error: 'Token no válido' });
  }
}

const HASH = p => crypto.createHash('md5')
  .update(String(p)).digest('hex');

app.post('/api/login', async (req, res, next) => {
  try {
    const { email, password } = req.body || {};

    if (typeof email !== 'string' ||
        typeof password !== 'string' ||
        !email || !password) {
      return res.status(400).json({ error: 'Datos no válidos' });
    }

    const [filas] = await db.query(
      'SELECT id, email, nombre, role, password FROM usuarios WHERE email = ? AND role = ?',
      [email, 'admin']
    );

    const u = filas[0];

    if (!u || u.password !== HASH(password)) {
      return res.status(401).json({ error: 'Credenciales inválidas' });
    }

    const token = jwt.sign(
      { sub: u.id, email: u.email, nombre: u.nombre, role: u.role },
      JWT_SECRET,
      {
        algorithm: 'HS256',
        audience: 'gymnebula-admin',
        expiresIn: '15m'
      }
    );

    res.json({
      token,
      usuario: { id: u.id, nombre: u.nombre, role: u.role }
    });
  } catch (err) {
    next(err);
  }
});

app.get('/api/admin/ingresos', authAdmin, (req, res) => {
  res.json({
    mes: 'noviembre',
    cuotas: 18450,
    reservasPremium: 214
  });
});

app.use((err, req, res, next) => {
  console.error('Error interno:', err.code || err.name);
  res.status(500).json({ error: 'Error interno del servidor' });
});

app.listen(3001, '127.0.0.1', () => {
  console.log('gymnebula-admin escuchando en 127.0.0.1:3001');
});
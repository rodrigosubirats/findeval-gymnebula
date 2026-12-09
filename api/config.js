'use strict';

// Configuración de la aplicación — GymNebula (API)

const fs = require('node:fs');

function requiredEnv(name) {
  const value = process.env[name];

  if (!value || !value.trim()) {
    throw new Error(`Variable de entorno obligatoria: ${name}`);
  }

  return value;
}

const jwtSecret = requiredEnv('JWT_SECRET');

if (jwtSecret.length < 32) {
  throw new Error('JWT_SECRET debe tener al menos 32 caracteres');
}

module.exports = {
  JWT_SECRET: jwtSecret,
  DB: {
    host: '127.0.0.1',
    user: requiredEnv('DB_USER'),
    password: requiredEnv('DB_PASSWORD'),
    database: 'gymnebula',
    serverPublicKey: fs.readFileSync(
      '/etc/gymnebula-public/mysql-public-key.pem',
      'utf8'
    ),
    allowPublicKeyRetrieval: false
  },
  PUERTO: 3000
};
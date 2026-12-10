
'use strict';

const crypto = require('crypto');
const { promisify } = require('util');

const scrypt = promisify(crypto.scrypt);

const OPTIONS = {
  N: 131072,
  r: 8,
  p: 1,
  maxmem: 256 * 1024 * 1024
};

async function hashPassword(password) {
  if (typeof password !== 'string' || !password) {
    throw new TypeError('Contraseña no válida');
  }

  const salt = crypto.randomBytes(16);
  const hash = await scrypt(password, salt, 64, OPTIONS);

  return `scrypt$131072$8$1$${salt.toString('hex')}$${hash.toString('hex')}`;
}

async function verifyPassword(password, stored) {
  if (typeof password !== 'string' ||
      typeof stored !== 'string') {
    return false;
  }

  const parts = stored.split('$');

  if (parts.length !== 6 ||
      parts[0] !== 'scrypt' ||
      parts[1] !== '131072' ||
      parts[2] !== '8' ||
      parts[3] !== '1' ||
      !/^[a-f0-9]{32}$/.test(parts[4]) ||
      !/^[a-f0-9]{128}$/.test(parts[5])) {
    return false;
  }

  const salt = Buffer.from(parts[4], 'hex');
  const expected = Buffer.from(parts[5], 'hex');
  const actual = await scrypt(password, salt, 64, OPTIONS);

  return crypto.timingSafeEqual(actual, expected);
}

module.exports = { hashPassword, verifyPassword };

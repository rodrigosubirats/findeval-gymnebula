'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { hashPassword, verifyPassword } = require('../password');
test('Correct password', async () => { const hash = await hashPassword('Test-PPS'); assert.equal(await verifyPassword('Test-PPS', hash), true); });
test('Wrong password', async () => { const hash = await hashPassword('Test-PPS'); assert.equal(await verifyPassword('Incorrect', hash), false); });
test('Different salts', async () => { assert.notEqual(await hashPassword('Test-PPS'), await hashPassword('Test-PPS')); });
test('Invalid hash', async () => { assert.equal(await verifyPassword('Test-PPS', 'invalid'), false); });

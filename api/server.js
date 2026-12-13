// GymNebula — API de reservas del gimnasio
// Este código contiene vulnerabilidades DELIBERADAS con fines didácticos (práctica de fin de evaluación).
// No desplegar nunca fuera del laboratorio.
const express = require('express');
const jwt = require('jsonwebtoken');
const mysql = require('mysql2/promise');
const ejs = require('ejs');

const { hashPassword, verifyPassword } = require('./password');

function createApp(db, CONFIG) {
const app = express();


app.disable("x-powered-by");

app.use(express.json({ limit: '10kb' }));

const asyncHandler = fn => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

function auth(req, res, next) {
  const h = req.headers.authorization || '';
  const token = h.startsWith('Bearer ') ? h.slice(7) : null;
  if (!token) return res.status(401).json({ error: 'Falta el token de sesión' });

  let payload;
  try {
    payload = jwt.verify(token, CONFIG.JWT_SECRET, {
      algorithms: ['HS256']
    });
  } catch {
    return res.status(401).json({ error: 'Token no válido' });
  }

  if (payload.role !== 'cliente') {
    return res.status(403).json({ error: 'Requiere cliente' });
  }

  req.user = payload;
  next();
}



app.get('/api/salud', (req, res) => res.json({ ok: true, servicio: 'gymnebula-api' }));

// Registro de clientes nuevos desde la app
app.post('/api/registro', asyncHandler(async (req, res) => {
  const { email, password, nombre } = req.body || {};
  if (typeof email !== 'string' || typeof password !== 'string' || !email || !password) return res.status(400).json({ error: 'Faltan email o password' });
  const [existe] = await db.query('SELECT id FROM usuarios WHERE email = ?', [email]);
  if (existe.length) return res.status(409).json({ error: 'Ese email ya está registrado' });
  const rolFinal = 'cliente';
  await db.query('INSERT INTO usuarios (email, password, nombre, role) VALUES (?,?,?,?)',
    [email, await hashPassword(password), nombre || '', rolFinal]);
  res.status(201).json({ ok: true });
}));

app.post('/api/login', asyncHandler(async (req, res) => {
  const { email, password } = req.body || {};
  const [filas] = await db.query('SELECT id, email, nombre, role, password FROM usuarios WHERE email = ? AND role = ?', [email, 'cliente']);
  const u = filas[0];
  if (!u || !(await verifyPassword(password, u.password))) return res.status(401).json({ error: 'Credenciales inválidas' });
  const token = jwt.sign({ sub: u.id, email: u.email, nombre: u.nombre, role: u.role },
    CONFIG.JWT_SECRET, { expiresIn: '24h' });
  res.json({ token, usuario: { id: u.id, nombre: u.nombre, role: u.role } });
}));

app.get('/api/clases', asyncHandler(async (req, res) => {
  const [clases] = await db.query('SELECT id, nombre, aforo, plazas_libres, horario FROM clases ORDER BY horario');
  res.json(clases);
}));

app.post('/api/reservar', auth, asyncHandler(async (req, res) => {
  const claseId = Number(req.body && req.body.clase_id);
  if (!Number.isSafeInteger(claseId) || claseId <= 0) {
    return res.status(400).json({ error: 'Clase no valida' });
  }

  const conn = await db.getConnection();
  try {
    await conn.beginTransaction();

    const [clases] = await conn.query(
      'SELECT id FROM clases WHERE id = ? FOR UPDATE',
      [claseId]
    );

    if (clases.length !== 1) {
      await conn.rollback();
      return res.status(409).json({ error: 'Clase no disponible' });
    }

    const [existente] = await conn.query(
      'SELECT id FROM reservas WHERE usuario_id = ? AND clase_id = ? LIMIT 1',
      [req.user.sub, claseId]
    );

    if (existente.length) {
      await conn.rollback();
      return res.status(409).json({ error: 'Ya tienes una reserva para esta clase' });
    }

    const [cambio] = await conn.query(
      'UPDATE clases SET plazas_libres = plazas_libres - 1 WHERE id = ? AND plazas_libres > 0',
      [claseId]
    );

    if (cambio.affectedRows !== 1) {
      await conn.rollback();
      return res.status(409).json({ error: 'Clase no disponible' });
    }

    const [ok] = await conn.query(
      'INSERT INTO reservas (usuario_id, clase_id) VALUES (?,?)',
      [req.user.sub, claseId]
    );

    await conn.commit();
    return res.status(201).json({ id: ok.insertId });
  } catch (err) {
    await conn.rollback();
    throw err;
  } finally {
    conn.release();
  }
}));

app.get('/api/reservas/:id', auth, asyncHandler(async (req, res) => {
  const [filas] = await db.query(
    'SELECT r.id, r.clase_id, c.nombre, c.horario, r.usuario_id, u.email FROM reservas r ' +
    'JOIN clases c ON c.id = r.clase_id JOIN usuarios u ON u.id = r.usuario_id WHERE r.id = ? AND r.usuario_id = ?',
    [Number(req.params.id), req.user.sub]
  );
  if (!filas.length) return res.status(404).json({ error: 'Reserva no encontrada' });
  res.json(filas[0]);
}));

// Diploma personalizado para la pared del gimnasio
app.get('/api/diploma', (req, res) => {
  const texto = String(req.query.texto || '');
  const plantilla = '<h2>Diploma <%= texto %></h2><p>Emitido por GymNebula</p>';
  res.type('html').send(ejs.render(plantilla, { texto }));
});

app.use((err, req, res, next) => {
  if (res.headersSent) return next(err);
  console.error('Error API:', err.name);
  const status = err.status === 400 ? 400 : err.status === 413 ? 413 : 500;
  res.status(status).json({ error: status === 500 ? 'Error interno del servidor' : 'Peticion no valida' });
});

return app;
}

module.exports = { createApp };

if (require.main === module) {
const CONFIG = require('./config');
const app = createApp(mysql.createPool(CONFIG.DB), CONFIG);
app.listen(CONFIG.PUERTO, '10.77.30.10', () => {
  console.log(`gymnebula-api escuchando en http://10.77.30.10:${CONFIG.PUERTO}`);
});
}


'use strict';

let token = null;

function msg(texto) {
  document.getElementById('msg').textContent = texto;
}

async function pedir(url, opciones = {}) {
  const r = await fetch(url, opciones);
  const cuerpo = await r.json().catch(() => ({}));

  if (!r.ok) {
    if (r.status === 401 && token) {
      salir();
    }
    throw new Error(cuerpo.error || ('Error ' + r.status));
  }

  return cuerpo;
}

async function entrar(evento) {
  evento.preventDefault();

  try {
    const datos = await pedir('/api/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: document.getElementById('email').value,
        password: document.getElementById('pass').value
      })
    });

    if (datos.usuario.role !== 'admin' || !datos.token) {
      throw new Error('Acceso administrativo no autorizado');
    }

    token = datos.token;

    document.getElementById('hola').textContent =
      'Hola, ' + datos.usuario.nombre;

    document.getElementById('zona-login').hidden = true;
    document.getElementById('zona-admin').hidden = false;

    msg('Sesión iniciada correctamente.');
  } catch (e) {
    msg(e.message);
  } finally {
    document.getElementById('pass').value = '';
  }
}

async function ingresos() {
  try {
    const datos = await pedir('/api/admin/ingresos', {
      headers: { Authorization: 'Bearer ' + token }
    });

    document.getElementById('ingresos-out').textContent =
      JSON.stringify(datos, null, 2);
  } catch (e) {
    msg(e.message);
  }
}

function salir() {
  token = null;

  document.getElementById('zona-admin').hidden = true;
  document.getElementById('zona-login').hidden = false;
  document.getElementById('ingresos-out').textContent = '';
  document.getElementById('hola').textContent = '';
  document.getElementById('form-login').reset();

  msg('Sesión cerrada.');
}

document.getElementById('form-login')
  .addEventListener('submit', entrar);

document.getElementById('btn-ingresos')
  .addEventListener('click', ingresos);

document.getElementById('btn-salir')
  .addEventListener('click', salir);

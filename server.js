const express = require('express');
const bodyParser = require('body-parser');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const fs = require('fs').promises;
const path = require('path');

const app = express();
const PORT = 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'clave_secreta_super_segura_2026';

const TAREAS_FILE = path.join(__dirname, 'tareas.json');
const USUARIOS_FILE = path.join(__dirname, 'usuarios.json');

// Middlewares globales
app.use(express.json());
app.use(bodyParser.json());

// Logger para debugging
app.use((req, res, next) => {
  console.log(`[${new Date().toISOString()}] ${req.method} ${req.url}`);
  next();
});

// Funciones auxiliares con fs.promises
async function leerJSON(filePath, valorPorDefecto = []) {
  try {
    const data = await fs.readFile(filePath, 'utf8');
    return JSON.parse(data);
  } catch (error) {
    if (error.code === 'ENOENT') {
      await fs.writeFile(filePath, JSON.stringify(valorPorDefecto, null, 2), 'utf8');
      return valorPorDefecto;
    }
    throw error;
  }
}

async function escribirJSON(filePath, data) {
  await fs.writeFile(filePath, JSON.stringify(data, null, 2), 'utf8');
}

// Middleware de autenticación JWT
function authMiddleware(req, res, next) {
  const authHeader = req.headers['authorization'];
  if (!authHeader) {
    return res.status(401).json({ error: 'Token requerido en el header Authorization' });
  }

  const token = authHeader.startsWith('Bearer ')
    ? authHeader.slice(7)
    : authHeader;

  jwt.verify(token, JWT_SECRET, (err, decoded) => {
    if (err) {
      return res.status(403).json({ error: 'Token inválido o expirado' });
    }
    req.user = decoded;
    console.log('Usuario autenticado:', decoded.username);
    next();
  });
}

// Rutas de autenticación
app.post('/register', async (req, res, next) => {
  try {
    const { username, password } = req.body;
    if (!username || !password) {
      const err = new Error('Debes enviar username y password');
      err.status = 400;
      return next(err);
    }

    const usuarios = await leerJSON(USUARIOS_FILE, []);
    const existe = usuarios.find((u) => u.username === username);
    if (existe) {
      const err = new Error('El usuario ya existe');
      err.status = 409;
      return next(err);
    }

    const hashedPassword = await bcrypt.hash(password, 10);
    const nuevoUsuario = {
      id: usuarios.length > 0 ? usuarios[usuarios.length - 1].id + 1 : 1,
      username,
      password: hashedPassword
    };

    usuarios.push(nuevoUsuario);
    await escribirJSON(USUARIOS_FILE, usuarios);

    res.status(201).json({
      mensaje: 'Usuario registrado correctamente',
      usuario: { id: nuevoUsuario.id, username: nuevoUsuario.username }
    });
  } catch (error) {
    next(error);
  }
});

app.post('/login', async (req, res, next) => {
  try {
    const { username, password } = req.body;
    if (!username || !password) {
      const err = new Error('Debes enviar username y password');
      err.status = 400;
      return next(err);
    }

    const usuarios = await leerJSON(USUARIOS_FILE, []);
    const usuario = usuarios.find((u) => u.username === username);
    if (!usuario) {
      const err = new Error('Credenciales inválidas');
      err.status = 401;
      return next(err);
    }

    const passwordValida = await bcrypt.compare(password, usuario.password);
    if (!passwordValida) {
      const err = new Error('Credenciales inválidas');
      err.status = 401;
      return next(err);
    }

    const token = jwt.sign(
      { id: usuario.id, username: usuario.username },
      JWT_SECRET,
      { expiresIn: '2h' }
    );

    res.json({
      mensaje: 'Inicio de sesión exitoso',
      token
    });
  } catch (error) {
    next(error);
  }
});

// Rutas CRUD de tareas (protegidas)
app.get('/tareas', authMiddleware, async (req, res, next) => {
  try {
    const tareas = await leerJSON(TAREAS_FILE, []);
    res.json(tareas);
  } catch (error) {
    next(error);
  }
});

app.post('/tareas', authMiddleware, async (req, res, next) => {
  try {
    const { titulo, descripcion, completada } = req.body;
    if (!titulo || !descripcion) {
      const err = new Error('La tarea debe incluir título y descripción');
      err.status = 400;
      return next(err);
    }

    const tareas = await leerJSON(TAREAS_FILE, []);
    const nuevaTarea = {
      id: tareas.length > 0 ? tareas[tareas.length - 1].id + 1 : 1,
      titulo,
      descripcion,
      completada: Boolean(completada)
    };

    tareas.push(nuevaTarea);
    await escribirJSON(TAREAS_FILE, tareas);

    res.status(201).json({
      mensaje: 'Tarea creada exitosamente',
      tarea: nuevaTarea
    });
  } catch (error) {
    next(error);
  }
});

app.put('/tareas/:id', authMiddleware, async (req, res, next) => {
  try {
    const id = parseInt(req.params.id, 10);
    const { titulo, descripcion, completada } = req.body;
    const tareas = await leerJSON(TAREAS_FILE, []);

    const index = tareas.findIndex((t) => t.id === id);
    if (index === -1) {
      const err = new Error(`Tarea con id ${id} no encontrada`);
      err.status = 404;
      return next(err);
    }

    tareas[index] = {
      ...tareas[index],
      titulo: titulo !== undefined ? titulo : tareas[index].titulo,
      descripcion: descripcion !== undefined ? descripcion : tareas[index].descripcion,
      completada: completada !== undefined ? Boolean(completada) : tareas[index].completada
    };

    await escribirJSON(TAREAS_FILE, tareas);

    res.json({
      mensaje: 'Tarea actualizada correctamente',
      tarea: tareas[index]
    });
  } catch (error) {
    next(error);
  }
});

app.delete('/tareas/:id', authMiddleware, async (req, res, next) => {
  try {
    const id = parseInt(req.params.id, 10);
    const tareas = await leerJSON(TAREAS_FILE, []);

    const index = tareas.findIndex((t) => t.id === id);
    if (index === -1) {
      const err = new Error(`Tarea con id ${id} no encontrada`);
      err.status = 404;
      return next(err);
    }

    const eliminada = tareas.splice(index, 1)[0];
    await escribirJSON(TAREAS_FILE, tareas);

    res.json({
      mensaje: 'Tarea eliminada correctamente',
      tarea: eliminada
    });
  } catch (error) {
    next(error);
  }
});

// Middleware catch-all para rutas no encontradas (404)
app.use((req, res, next) => {
  const err = new Error('Ruta no encontrada');
  err.status = 404;
  next(err);
});

// Middleware personalizado para manejo de errores
app.use((err, req, res, next) => {
  console.error('Error capturado:', err.stack);
  res.status(err.status || 500).json({
    error: err.message || 'Error interno del servidor'
  });
});

app.listen(PORT, () => {
  console.log(`Servidor iniciado en puerto ${PORT}`);
});
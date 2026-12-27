const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const sqlite3 = require('sqlite3').verbose();
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const path = require('path');
const fs = require('fs');
const multer = require('multer');

const app = express();
const server = http.createServer(app);
const io = new Server(server);

const SECRET = process.env.JWT_SECRET || 'banana-secret-key-2026';
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'banana-admin-2026';
const PORT = process.env.PORT || 3000;

const uploadDir = path.join(__dirname, 'public', 'uploads');
if (!fs.existsSync(uploadDir)) fs.mkdirSync(uploadDir, { recursive: true });

const storage = multer.diskStorage({
  destination: (_, __, cb) => cb(null, uploadDir),
  filename: (_, file, cb) => {
    const ext = path.extname(file.originalname).toLowerCase();
    cb(null, `${Date.now()}-${Math.round(Math.random() * 1e9)}${ext}`);
  }
});
const upload = multer({
  storage,
  limits: { fileSize: 5 * 1024 * 1024 },
  fileFilter: (_, file, cb) => {
    if (/^image\/(jpeg|png|webp|gif)$/.test(file.mimetype)) cb(null, true);
    else cb(new Error('Можно загружать только картинки (JPG, PNG, WEBP, GIF)'));
  }
});

app.use(cors());
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

const db = new sqlite3.Database('./database.sqlite');
db.serialize(() => {
  db.run(`CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL,
    avatar TEXT DEFAULT '😎',
    status TEXT DEFAULT 'Bello! Ищу бананы...',
    bio TEXT DEFAULT '',
    is_banned INTEGER DEFAULT 0,
    badges TEXT DEFAULT '[]'
  )`);

  // Миграции для существующей БД
  db.run(`ALTER TABLE users ADD COLUMN bio TEXT DEFAULT ''`, () => {});
  db.run(`ALTER TABLE users ADD COLUMN is_banned INTEGER DEFAULT 0`, () => {});
  db.run(`ALTER TABLE users ADD COLUMN badges TEXT DEFAULT '[]'`, () => {});

  db.run(`CREATE TABLE IF NOT EXISTS badges (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    emoji TEXT NOT NULL,
    name TEXT NOT NULL
  )`);

  db.run(`CREATE TABLE IF NOT EXISTS posts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    username TEXT NOT NULL,
    avatar TEXT NOT NULL,
    text TEXT NOT NULL,
    image TEXT,
    likes INTEGER DEFAULT 0,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  )`);
  db.run(`ALTER TABLE posts ADD COLUMN image TEXT`, () => {});

  db.run(`CREATE TABLE IF NOT EXISTS comments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    post_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    username TEXT NOT NULL,
    avatar TEXT NOT NULL,
    text TEXT NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  )`);

  db.run(`CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER,
    username TEXT NOT NULL,
    avatar TEXT NOT NULL,
    text TEXT NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  )`);
  db.run(`ALTER TABLE messages ADD COLUMN user_id INTEGER`, () => {});

  db.run(`CREATE TABLE IF NOT EXISTS direct_messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    from_id INTEGER NOT NULL,
    to_id INTEGER NOT NULL,
    text TEXT NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  )`);
});

function parseBadges(raw) {
  try { return JSON.parse(raw || '[]'); } catch { return []; }
}

function getUserSafe(row) {
  if (!row) return null;
  return {
    id: row.id,
    username: row.username,
    avatar: row.avatar,
    status: row.status || '',
    bio: row.bio || '',
    is_banned: !!row.is_banned,
    badges: parseBadges(row.badges)
  };
}

function auth(req, res, next) {
  const token = req.headers.authorization?.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'Нужно войти в аккаунт' });
  try {
    const decoded = jwt.verify(token, SECRET);
    db.get(`SELECT * FROM users WHERE id = ?`, [decoded.id], (err, user) => {
      if (!user) return res.status(401).json({ error: 'Пользователь не найден' });
      if (user.is_banned) return res.status(403).json({ error: 'Ваш аккаунт забанен' });
      req.user = getUserSafe(user);
      next();
    });
  } catch {
    res.status(401).json({ error: 'Недействительный токен' });
  }
}

function adminAuth(req, res, next) {
  const token = req.headers['x-admin-token'];
  if (!token) return res.status(401).json({ error: 'Нужен вход в админ-панель' });
  try {
    const decoded = jwt.verify(token, SECRET);
    if (!decoded.admin) return res.status(403).json({ error: 'Нет прав администратора' });
    next();
  } catch {
    res.status(401).json({ error: 'Недействительный админ-токен' });
  }
}

// Регистрация (только логин и пароль)
app.post('/api/register', async (req, res) => {
  const { username, password, avatar } = req.body;
  if (!username || !password) return res.status(400).json({ error: 'Заполните имя и пароль' });
  if (password.length < 4) return res.status(400).json({ error: 'Пароль от 4 символов' });

  const hash = await bcrypt.hash(password, 10);
  db.run(
    `INSERT INTO users (username, password, avatar, bio, is_banned, badges) VALUES (?, ?, ?, ?, 0, '[]')`,
    [username.trim(), hash, avatar || '😎', ''],
    function (err) {
      if (err) return res.status(400).json({ error: 'Такое имя уже занято' });
      const user = { id: this.lastID, username: username.trim(), avatar: avatar || '😎', bio: '', badges: [], is_banned: false };
      const token = jwt.sign({ id: user.id }, SECRET);
      res.json({ token, user });
    }
  );
});

// Вход
app.post('/api/login', (req, res) => {
  const { username, password } = req.body;
  db.get(`SELECT * FROM users WHERE username = ?`, [username?.trim()], async (err, user) => {
    if (!user || !(await bcrypt.compare(password || '', user.password))) {
      return res.status(400).json({ error: 'Неверный логин или пароль' });
    }
    if (user.is_banned) return res.status(403).json({ error: 'Ваш аккаунт забанен администратором' });
    const token = jwt.sign({ id: user.id }, SECRET);
    res.json({ token, user: getUserSafe(user) });
  });
});

// Обновить описание и/или имя пользователя
app.post('/api/profile', auth, (req, res) => {
  const bio = typeof req.body.bio === 'string' ? req.body.bio.trim().slice(0, 300) : req.user.bio;
  const newUsername = typeof req.body.username === 'string' ? req.body.username.trim().slice(0, 32) : req.user.username;

  if (!newUsername) return res.status(400).json({ error: 'Имя не может быть пустым' });

  const updateAll = (finalName) => {
    db.run(`UPDATE users SET username = ?, bio = ? WHERE id = ?`, [finalName, bio, req.user.id], (err) => {
      if (err) return res.status(400).json({ error: 'Такое имя уже занято' });
      if (finalName !== req.user.username) {
        db.run(`UPDATE posts SET username = ? WHERE user_id = ?`, [finalName, req.user.id]);
        db.run(`UPDATE comments SET username = ? WHERE user_id = ?`, [finalName, req.user.id]);
        db.run(`UPDATE messages SET username = ? WHERE user_id = ?`, [finalName, req.user.id]);
      }
      const token = jwt.sign({ id: req.user.id }, SECRET);
      res.json({ token, user: { ...req.user, username: finalName, bio } });
    });
  };
  updateAll(newUsername);
});

// Личная страница пользователя + его посты
app.get('/api/users/:id', (req, res) => {
  const uid = Number(req.params.id);
  db.get(`SELECT * FROM users WHERE id = ?`, [uid], (err, row) => {
    if (!row) return res.status(404).json({ error: 'Пользователь не найден' });
    const user = getUserSafe(row);
    db.all(`SELECT * FROM posts WHERE user_id = ? ORDER BY id DESC`, [uid], (err2, posts) => {
      if (!posts || !posts.length) return res.json({ user, posts: [] });
      db.all(`SELECT * FROM comments ORDER BY id ASC`, [], (err3, comments) => {
        const byPost = {};
        (comments || []).forEach(c => {
          if (!byPost[c.post_id]) byPost[c.post_id] = [];
          byPost[c.post_id].push(c);
        });
        res.json({ user, posts: posts.map(p => ({ ...p, comments: byPost[p.id] || [] })) });
      });
    });
  });
});

// Загрузка реальной аватарки
app.post('/api/avatar', auth, upload.single('avatar'), (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'Файл не выбран' });
  const avatarUrl = `/uploads/${req.file.filename}`;

  db.run(`UPDATE users SET avatar = ? WHERE id = ?`, [avatarUrl, req.user.id], (err) => {
    if (err) return res.status(500).json({ error: 'Ошибка сохранения' });
    db.run(`UPDATE posts SET avatar = ? WHERE user_id = ?`, [avatarUrl, req.user.id]);
    db.run(`UPDATE comments SET avatar = ? WHERE user_id = ?`, [avatarUrl, req.user.id]);
    db.run(`UPDATE messages SET avatar = ? WHERE user_id = ?`, [avatarUrl, req.user.id]);
    const token = jwt.sign({ id: req.user.id }, SECRET);
    res.json({ token, user: { ...req.user, avatar: avatarUrl } });
  });
});

// Все посты с комментариями
app.get('/api/posts', (req, res) => {
  db.all(`SELECT * FROM posts ORDER BY id DESC LIMIT 100`, [], (err, posts) => {
    if (!posts || !posts.length) return res.json([]);
    db.all(`SELECT id, badges FROM users`, [], (eU, uRows) => {
      const badgeMap = {};
      (uRows || []).forEach(u => { badgeMap[u.id] = parseBadges(u.badges); });
      db.all(`SELECT * FROM comments ORDER BY id ASC`, [], (err2, comments) => {
        const byPost = {};
        (comments || []).forEach(c => {
          if (!byPost[c.post_id]) byPost[c.post_id] = [];
          byPost[c.post_id].push({ ...c, badges: badgeMap[c.user_id] || [] });
        });
        res.json(posts.map(p => ({ ...p, badges: badgeMap[p.user_id] || [], comments: byPost[p.id] || [] })));
      });
    });
  });
});

// Создать пост
app.post('/api/posts', auth, upload.single('image'), (req, res) => {
  const text = (req.body.text || '').trim();
  const image = req.file ? `/uploads/${req.file.filename}` : null;
  if (!text && !image) return res.status(400).json({ error: 'Добавьте текст или фото' });

  db.run(
    `INSERT INTO posts (user_id, username, avatar, text, image) VALUES (?, ?, ?, ?, ?)`,
    [req.user.id, req.user.username, req.user.avatar, text, image],
    function () {
      db.get(`SELECT * FROM posts WHERE id = ?`, [this.lastID], (_, post) => {
        const fullPost = { ...post, badges: req.user.badges, comments: [] };
        io.emit('new_post', fullPost);
        res.json(fullPost);
      });
    }
  );
});

// Комментарий
app.post('/api/posts/:id/comments', auth, (req, res) => {
  const text = (req.body.text || '').trim();
  const postId = Number(req.params.id);
  if (!text) return res.status(400).json({ error: 'Пустой комментарий' });

  db.run(
    `INSERT INTO comments (post_id, user_id, username, avatar, text) VALUES (?, ?, ?, ?, ?)`,
    [postId, req.user.id, req.user.username, req.user.avatar, text],
    function () {
      db.get(`SELECT * FROM comments WHERE id = ?`, [this.lastID], (_, comment) => {
        const full = { ...comment, badges: req.user.badges };
        io.emit('new_comment', full);
        res.json(full);
      });
    }
  );
});

// Лайк (Банан)
app.post('/api/posts/:id/like', auth, (req, res) => {
  db.run(`UPDATE posts SET likes = likes + 1 WHERE id = ?`, [req.params.id], function () {
    db.get(`SELECT id, likes FROM posts WHERE id = ?`, [req.params.id], (_, row) => {
      if (row) io.emit('update_like', row);
      res.json(row || {});
    });
  });
});

// Список пользователей
app.get('/api/users', (req, res) => {
  db.all(`SELECT * FROM users ORDER BY id DESC`, [], (err, rows) => {
    res.json((rows || []).map(getUserSafe));
  });
});

// История общего чата
app.get('/api/messages', (req, res) => {
  db.all(`SELECT * FROM messages ORDER BY id DESC LIMIT 50`, [], (err, rows) => {
    res.json((rows || []).reverse());
  });
});

// Личные сообщения (ЛС)
app.get('/api/dm/:peerId', auth, (req, res) => {
  const peerId = Number(req.params.peerId);
  db.all(
    `SELECT * FROM direct_messages
     WHERE (from_id = ? AND to_id = ?) OR (from_id = ? AND to_id = ?)
     ORDER BY id ASC LIMIT 200`,
    [req.user.id, peerId, peerId, req.user.id],
    (err, rows) => res.json(rows || [])
  );
});

app.post('/api/dm/:peerId', auth, (req, res) => {
  const peerId = Number(req.params.peerId);
  const text = String(req.body.text || '').trim();
  if (!text) return res.status(400).json({ error: 'Пустое сообщение' });
  db.run(
    `INSERT INTO direct_messages (from_id, to_id, text) VALUES (?, ?, ?)`,
    [req.user.id, peerId, text],
    function () {
      const msg = { id: this.lastID, from_id: req.user.id, to_id: peerId, text, created_at: new Date().toISOString() };
      io.emit('dm_message', msg);
      res.json(msg);
    }
  );
});

// ====== АДМИН-ПАНЕЛЬ ======
app.post('/api/admin/login', (req, res) => {
  if (req.body.password !== ADMIN_PASSWORD) {
    return res.status(401).json({ error: 'Неверный пароль администратора' });
  }
  const adminToken = jwt.sign({ admin: true }, SECRET, { expiresIn: '12h' });
  res.json({ adminToken });
});

app.get('/api/admin/badges', adminAuth, (req, res) => {
  db.all(`SELECT * FROM badges ORDER BY id DESC`, [], (err, rows) => res.json(rows || []));
});

app.post('/api/admin/badges', adminAuth, (req, res) => {
  const emoji = String(req.body.emoji || '').trim().slice(0, 8);
  const name = String(req.body.name || '').trim().slice(0, 24);
  if (!emoji || !name) return res.status(400).json({ error: 'Укажите смайлик и название значка' });
  db.run(`INSERT INTO badges (emoji, name) VALUES (?, ?)`, [emoji, name], function () {
    res.json({ id: this.lastID, emoji, name });
  });
});

app.post('/api/admin/users/:id/ban', adminAuth, (req, res) => {
  const uid = Number(req.params.id);
  const ban = req.body.ban ? 1 : 0;
  db.run(`UPDATE users SET is_banned = ? WHERE id = ?`, [ban, uid], () => {
    res.json({ id: uid, is_banned: !!ban });
  });
});

app.post('/api/admin/users/:id/badge', adminAuth, (req, res) => {
  const uid = Number(req.params.id);
  const { emoji, name } = req.body;
  if (!emoji || !name) return res.status(400).json({ error: 'Выберите значок' });
  db.get(`SELECT badges FROM users WHERE id = ?`, [uid], (err, row) => {
    if (!row) return res.status(404).json({ error: 'Пользователь не найден' });
    const list = parseBadges(row.badges);
    if (!list.some(b => b.emoji === emoji && b.name === name)) {
      list.push({ emoji, name });
    }
    db.run(`UPDATE users SET badges = ? WHERE id = ?`, [JSON.stringify(list), uid], () => {
      res.json({ id: uid, badges: list });
    });
  });
});

// ====== SOCKET.IO: ЧАТ + WEBRTC ЗВОНКИ ======
const callRooms = {}; // roomId -> { socketId: { userId, username, avatar } }

io.on('connection', (socket) => {
  socket.on('chat_message', ({ token, text }) => {
    if (!text?.trim()) return;
    try {
      const decoded = jwt.verify(token, SECRET);
      db.get(`SELECT * FROM users WHERE id = ?`, [decoded.id], (err, u) => {
        if (!u || u.is_banned) return;
        db.run(
          `INSERT INTO messages (user_id, username, avatar, text) VALUES (?, ?, ?, ?)`,
          [u.id, u.username, u.avatar, text.trim()],
          function () {
            io.emit('chat_message', {
              id: this.lastID,
              user_id: u.id,
              username: u.username,
              avatar: u.avatar,
              text: text.trim(),
              created_at: new Date().toISOString()
            });
          }
        );
      });
    } catch {}
  });

  // Вход в комнату звонка (без лимита участников)
  socket.on('call_join', ({ roomId, token }) => {
    try {
      const decoded = jwt.verify(token, SECRET);
      db.get(`SELECT * FROM users WHERE id = ?`, [decoded.id], (err, u) => {
        if (!u || u.is_banned) return;
        const room = String(roomId || 'general').slice(0, 40);
        socket.join('call:' + room);
        socket.data.callRoom = room;
        if (!callRooms[room]) callRooms[room] = {};

        const existingPeers = Object.entries(callRooms[room]).map(([sid, info]) => ({ socketId: sid, ...info }));
        callRooms[room][socket.id] = { userId: u.id, username: u.username, avatar: u.avatar };

        socket.emit('call_peers', existingPeers);
        socket.to('call:' + room).emit('call_user_joined', {
          socketId: socket.id,
          userId: u.id,
          username: u.username,
          avatar: u.avatar
        });
      });
    } catch {}
  });

  socket.on('webrtc_offer', ({ to, offer }) => {
    io.to(to).emit('webrtc_offer', { from: socket.id, offer });
  });
  socket.on('webrtc_answer', ({ to, answer }) => {
    io.to(to).emit('webrtc_answer', { from: socket.id, answer });
  });
  socket.on('webrtc_ice', ({ to, candidate }) => {
    io.to(to).emit('webrtc_ice', { from: socket.id, candidate });
  });

  const leaveCall = () => {
    const room = socket.data.callRoom;
    if (room && callRooms[room]?.[socket.id]) {
      delete callRooms[room][socket.id];
      socket.to('call:' + room).emit('call_user_left', { socketId: socket.id });
      socket.leave('call:' + room);
      socket.data.callRoom = null;
    }
  };
  socket.on('call_leave', leaveCall);
  socket.on('disconnect', leaveCall);
});

server.listen(PORT, () => console.log(`Banana запущен на http://localhost:${PORT} | Пароль админа: ${ADMIN_PASSWORD}`));
const express = require('express');
const cors = require('cors');
const cookieParser = require('cookie-parser');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 8000;
const DB_FILE = path.join(__dirname, 'db.json');

// Ограничиваем размер входящего JSON (защита от перегрузки памяти)
app.use(express.json({ limit: '50kb' }));
app.use(cookieParser());
app.use(cors({ origin: true, credentials: true }));

// Защита от спама/брутфорса (Rate Limiter в памяти)
const rateLimits = new Map();
function rateLimit(maxRequests, windowMs) {
  return (req, res, next) => {
    const key = `${req.ip}:${req.path}`;
    const now = Date.now();
    const record = rateLimits.get(key) || { count: 0, resetAt: now + windowMs };

    if (now > record.resetAt) {
      record.count = 0;
      record.resetAt = now + windowMs;
    }
    record.count += 1;
    rateLimits.set(key, record);

    if (record.count > maxRequests) {
      return res.status(429).json({ detail: 'Слишком много запросов. Подождите минуту.' });
    }
    next();
  };
}

// Работа с базой данных
function readDB() {
  if (!fs.existsSync(DB_FILE)) {
    fs.writeFileSync(
      DB_FILE,
      JSON.stringify({ users: [], articles: [], comments: [], sessions: {} }, null, 2)
    );
  }
  const data = JSON.parse(fs.readFileSync(DB_FILE, 'utf-8'));
  if (!data.comments) data.comments = [];
  if (!data.sessions) data.sessions = {};
  return data;
}

function writeDB(data) {
  fs.writeFileSync(DB_FILE, JSON.stringify(data, null, 2));
}

// Безопасное хэширование пароля с солью (scrypt)
function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${hash}`;
}

function verifyPassword(password, stored) {
  const [salt, originalHash] = stored.split(':');
  if (!salt || !originalHash) return false;
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return crypto.timingSafeEqual(Buffer.from(hash, 'hex'), Buffer.from(originalHash, 'hex'));
}

// Проверка авторизации (сессии хранятся в БД, не слетают при перезапуске)
function getCurrentUser(req, res, next) {
  const token = req.cookies.my_access_token;
  if (!token) return res.status(401).json({ detail: 'Не авторизован' });

  const db = readDB();
  const userId = db.sessions[token];
  if (!userId) return res.status(401).json({ detail: 'Сессия истекла' });

  const user = db.users.find((u) => u.id === userId);
  if (!user) return res.status(401).json({ detail: 'Пользователь не найден' });

  req.user = {
    id: user.id,
    username: user.username,
    role: user.role,
    status: user.status || 'в сети',
    bio: user.bio || 'Пользователь пока не заполнил описание.',
  };
  next();
}

// --- 1. АВТОРИЗАЦИЯ И УНИКАЛЬНОСТЬ ИМЁН ---
app.post('/register', rateLimit(10, 60_000), (req, res) => {
  const rawUsername = (req.body.username || '').toString().trim();
  const password = (req.body.password || '').toString();

  // Валидация формата логина и пароля
  if (!/^[a-zA-Zа-яА-ЯёЁ0-9_-]{3,20}$/.test(rawUsername)) {
    return res.status(400).json({
      detail: 'Имя должно быть от 3 до 20 символов (буквы, цифры, _ или -)',
    });
  }
  if (password.length < 6 || password.length > 64) {
    return res.status(400).json({ detail: 'Пароль должен быть от 6 до 64 символов' });
  }

  const db = readDB();
  // Строгая проверка уникальности без учёта регистра (Alex === alex)
  const isTaken = db.users.some(
    (u) => u.username.toLowerCase() === rawUsername.toLowerCase()
  );
  if (isTaken) {
    return res.status(400).json({ detail: 'Это имя пользователя уже занято' });
  }

  const newUser = {
    id: Date.now(),
    username: rawUsername,
    password: hashPassword(password),
    role: 'author',
    status: 'Новичок на форуме',
    bio: '',
  };

  db.users.push(newUser);
  writeDB(db);
  res.json({ message: `Пользователь ${rawUsername} зарегистрирован!` });
});

app.post('/login', rateLimit(10, 60_000), (req, res) => {
  const rawUsername = (req.body.username || '').toString().trim();
  const password = (req.body.password || '').toString();

  const db = readDB();
  const user = db.users.find(
    (u) => u.username.toLowerCase() === rawUsername.toLowerCase()
  );

  if (!user || !verifyPassword(password, user.password)) {
    return res.status(401).json({ detail: 'Неверное имя пользователя или пароль' });
  }

  const token = crypto.randomBytes(32).toString('hex');
  db.sessions[token] = user.id;
  writeDB(db);

  res.cookie('my_access_token', token, {
    httpOnly: true,
    sameSite: 'lax',
    maxAge: 7 * 24 * 60 * 60 * 1000, // 7 дней
  });

  res.json({ access_token: token, role: user.role, username: user.username });
});

app.post('/logout', (req, res) => {
  const token = req.cookies.my_access_token;
  if (token) {
    const db = readDB();
    delete db.sessions[token];
    writeDB(db);
  }
  res.clearCookie('my_access_token');
  res.json({ message: 'Вы вышли из аккаунта' });
});

app.get('/me', getCurrentUser, (req, res) => {
  res.json(req.user);
});

// Обновление статуса и описания профиля
app.patch('/me', getCurrentUser, (req, res) => {
  const status = (req.body.status || '').toString().trim().slice(0, 80);
  const bio = (req.body.bio || '').toString().trim().slice(0, 500);

  const db = readDB();
  const user = db.users.find((u) => u.id === req.user.id);
  if (user) {
    if (status) user.status = status;
    user.bio = bio;
    writeDB(db);
  }
  res.json({ message: 'Профиль обновлён' });
});

// --- 2. ВОПРОСЫ (ПОСТЫ) И ОТВЕТЫ (КОММЕНТАРИИ) ---
app.get('/articles', (req, res) => {
  const search = (req.query.search || '').toString().toLowerCase().trim();
  const filter = (req.query.filter || 'all').toString();
  const sort = (req.query.sort || 'new').toString();

  const db = readDB();
  let list = db.articles
    .filter((a) => a.status === 'published')
    .map((article) => {
      const answersCount = db.comments.filter((c) => c.article_id === article.id).length;
      return { ...article, answers_count: answersCount };
    });

  if (search) {
    list = list.filter(
      (a) =>
        a.title.toLowerCase().includes(search) ||
        a.tags.toLowerCase().includes(search) ||
        a.author_name.toLowerCase().includes(search)
    );
  }

  if (filter === 'unanswered') {
    list = list.filter((a) => a.answers_count === 0);
  }

  if (sort === 'popular') {
    list.sort((a, b) => b.answers_count - a.answers_count || b.id - a.id);
  } else {
    list.sort((a, b) => b.id - a.id);
  }

  res.json({ articles: list });
});

// Один вопрос со всеми ответами
app.get('/articles/:id', (req, res) => {
  const id = Number(req.params.id);
  const db = readDB();
  const article = db.articles.find((a) => a.id === id);
  if (!article) return res.status(404).json({ detail: 'Вопрос не найден' });

  const comments = db.comments
    .filter((c) => c.article_id === id)
    .sort((a, b) => a.id - b.id);

  res.json({ article, comments });
});

// Создать вопрос
app.post('/articles', getCurrentUser, rateLimit(15, 60_000), (req, res) => {
  const title = (req.body.title || '').toString().trim();
  const tags = (req.body.tags || '').toString().trim().slice(0, 150);

  if (title.length < 5 || title.length > 2000) {
    return res.status(400).json({ detail: 'Текст вопроса должен быть от 5 до 2000 символов' });
  }

  const db = readDB();
  const newArticle = {
    id: Date.now(),
    author_id: req.user.id,
    author_name: req.user.username,
    title,
    tags,
    status: 'published',
    created_at: new Date().toLocaleDateString('ru-RU'),
  };

  db.articles.unshift(newArticle);
  writeDB(db);
  res.json({ message: 'Опубликовано', article_id: newArticle.id });
});

// Удалить свой вопрос
app.delete('/articles/:id', getCurrentUser, (req, res) => {
  const id = Number(req.params.id);
  const db = readDB();
  const index = db.articles.findIndex((a) => a.id === id);

  if (index === -1) return res.status(404).json({ detail: 'Вопрос не найден' });
  if (db.articles[index].author_id !== req.user.id) {
    return res.status(403).json({ detail: 'Можно удалять только свои вопросы' });
  }

  db.articles.splice(index, 1);
  db.comments = db.comments.filter((c) => c.article_id !== id);
  writeDB(db);
  res.json({ message: 'Вопрос удалён' });
});

// Добавить ответ на вопрос
app.post('/articles/:id/comments', getCurrentUser, rateLimit(20, 60_000), (req, res) => {
  const articleId = Number(req.params.id);
  const text = (req.body.text || '').toString().trim();

  if (text.length < 2 || text.length > 1500) {
    return res.status(400).json({ detail: 'Ответ должен быть от 2 до 1500 символов' });
  }

  const db = readDB();
  const articleExists = db.articles.some((a) => a.id === articleId);
  if (!articleExists) return res.status(404).json({ detail: 'Вопрос не найден' });

  const newComment = {
    id: Date.now(),
    article_id: articleId,
    author_id: req.user.id,
    author_name: req.user.username,
    text,
    created_at: new Date().toLocaleTimeString('ru-RU', { hour: '2-digit', minute: '2-digit' }),
  };

  db.comments.push(newComment);
  writeDB(db);
  res.json({ comment: newComment });
});

app.get('/my-articles', getCurrentUser, (req, res) => {
  const db = readDB();
  const articles = db.articles.filter((a) => a.author_id === req.user.id);
  const comments = db.comments.filter((c) => c.author_id === req.user.id);
  res.json({ articles, comments });
});

// Удалить свой ответ
app.delete('/articles/:articleId/comments/:commentId', getCurrentUser, (req, res) => {
  const commentId = Number(req.params.commentId);
  const db = readDB();
  const idx = db.comments.findIndex((c) => c.id === commentId);

  if (idx === -1) return res.status(404).json({ detail: 'Ответ не найден' });
  if (db.comments[idx].author_id !== req.user.id) {
    return res.status(403).json({ detail: 'Можно удалять только свои ответы' });
  }

  db.comments.splice(idx, 1);
  writeDB(db);
  res.json({ message: 'Ответ удалён' });
});

// Популярные теги из реальных вопросов
app.get('/tags/popular', (req, res) => {
  const db = readDB();
  const counts = {};
  db.articles.forEach((art) => {
    if (!art.tags) return;
    art.tags.split(',').forEach((raw) => {
      const tag = raw.trim().replace(/^#/, '');
      if (tag) counts[tag] = (counts[tag] || 0) + 1;
    });
  });
  const sorted = Object.entries(counts)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 8)
    .map(([tag]) => tag);
  res.json({ tags: sorted });
});

// --- РАЗДАЧА ФРОНТЕНДА ---
app.use(express.static(path.join(__dirname, 'dist')));
app.use((req, res) => {
  res.sendFile(path.join(__dirname, 'dist', 'index.html'));
});

app.listen(PORT, '0.0.0.0', () => {
  console.log(`Сервер запущен: http://localhost:${PORT}`);
});

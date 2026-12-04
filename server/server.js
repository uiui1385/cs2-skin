
require("dotenv").config();

const express = require("express");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const bcrypt = require("bcryptjs");
const Database = require("better-sqlite3");
const crypto = require("crypto");
const path = require("path");

const app = express();
const PORT = Number(process.env.PORT || 3000);

const requiredEnv = [
  "SESSION_SECRET",
  "ADMIN_PASSWORD",
  "BALE_WEBHOOK_SECRET"
];

for (const key of requiredEnv) {
  if (!process.env[key]) throw new Error(`Missing environment variable: ${key}`);
}

const db = new Database(process.env.DB_PATH || "./data.sqlite");
db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");

db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT UNIQUE NOT NULL,
  password TEXT NOT NULL,
  referral_code TEXT UNIQUE NOT NULL,
  connect_code TEXT UNIQUE NOT NULL,
  bale_chat_id TEXT,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS referrals (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  inviter_id INTEGER NOT NULL REFERENCES users(id),
  invited_id INTEGER NOT NULL UNIQUE REFERENCES users(id),
  status TEXT NOT NULL DEFAULT 'pending'
    CHECK(status IN ('pending','approved','rejected')),
  created_at TEXT DEFAULT CURRENT_TIMESTAMP,
  reviewed_at TEXT
);

CREATE TABLE IF NOT EXISTS reward_requests (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL UNIQUE REFERENCES users(id),
  status TEXT NOT NULL DEFAULT 'pending'
    CHECK(status IN ('pending','approved','rejected')),
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
`);

app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      imgSrc: ["'self'", "data:", "https://images.unsplash.com"],
      styleSrc: ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com"],
      fontSrc: ["'self'", "https://fonts.gstatic.com"],
      scriptSrc: ["'self'"],
      connectSrc: ["'self'"],
      objectSrc: ["'none'"],
      frameAncestors: ["'none'"]
    }
  }
}));

app.use(express.json({ limit: "20kb" }));
app.use(express.static(path.join(__dirname, "../public")));

const limiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 30,
  standardHeaders: true,
  legacyHeaders: false
});

app.use("/api", limiter);

const SECRET = process.env.SESSION_SECRET;
const INVITES_REQUIRED = Math.max(
  1, Math.min(10, Number(process.env.INVITES_REQUIRED || 3))
);

function randomCode(bytes = 12) {
  return crypto.randomBytes(bytes).toString("hex");
}

function sign(value) {
  return crypto.createHmac("sha256", SECRET)
    .update(value).digest("hex");
}

function setSession(res, userId) {
  const expires = Math.floor(Date.now() / 1000) + 7 * 86400;
  const payload = `${userId}.${expires}`;
  const token = `${payload}.${sign(payload)}`;

  res.cookie("session", token, {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "strict",
    path: "/",
    maxAge: 7 * 86400 * 1000
  });
}

function getUserId(req) {
  const token = req.headers.cookie?.split(";")
    .map(x => x.trim())
    .find(x => x.startsWith("session="))
    ?.slice(8);

  if (!token) return null;

  const parts = token.split(".");
  if (parts.length !== 3) return null;

  const [id, expires, signature] = parts;
  const payload = `${id}.${expires}`;

  if (!/^\d+$/.test(id) || !/^\d+$/.test(expires)) return null;
  if (Number(expires) < Date.now() / 1000) return null;

  const expected = Buffer.from(sign(payload));
  const received = Buffer.from(signature);

  if (expected.length !== received.length ||
      !crypto.timingSafeEqual(expected, received)) return null;

  return Number(id);
}

function auth(req, res, next) {
  const id = getUserId(req);
  if (!id) return res.status(401).json({ error: "ابتدا وارد حساب شوید" });

  const user = db.prepare("SELECT * FROM users WHERE id=?").get(id);
  if (!user) return res.status(401).json({ error: "حساب پیدا نشد" });

  req.user = user;
  next();
}

function admin(req, res, next) {
  const supplied = req.get("x-admin-key") || "";
  const expected = process.env.ADMIN_PASSWORD || "";

  const a = Buffer.from(supplied);
  const b = Buffer.from(expected);

  if (!a.length || a.length !== b.length ||
      !crypto.timingSafeEqual(a, b)) {
    return res.status(403).json({ error: "دسترسی مدیر لازم است" });
  }
  next();
}

async function bale(method, body) {
  const token = process.env.BALE_BOT_TOKEN;
  if (!token) return null;

  const response = await fetch(
    `https://tapi.bale.ai/bot${token}/${method}`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body)
    }
  );

  const result = await response.json();

  if (!response.ok || result.ok !== true) {
    throw new Error(result.description || "Bale API error");
  }
  return result.result;
}

async function notifyAdmin(message) {
  if (!process.env.ADMIN_BALE_CHAT_ID) return;
  try {
    await bale("sendMessage", {
      chat_id: process.env.ADMIN_BALE_CHAT_ID,
      text: message
    });
  } catch (error) {
    console.error("Bale notification failed:", error.message);
  }
}

// Registration
app.post("/api/register", async (req, res) => {
  const username = String(req.body.username || "").trim();
  const password = String(req.body.password || "");
  const referral = String(req.body.referral || "").trim();

  if (!/^[a-zA-Z0-9_]{3,24}$/.test(username)) {
    return res.status(400).json({ error: "نام کاربری نامعتبر است" });
  }

  if (password.length < 8 || password.length > 128) {
    return res.status(400).json({ error: "رمز باید بین ۸ تا ۱۲۸ کاراکتر باشد" });
  }

  const inviter = referral
    ? db.prepare("SELECT id FROM users WHERE referral_code=?").get(referral)
    : null;

  if (referral && !inviter) {
    return res.status(400).json({ error: "کد دعوت معتبر نیست" });
  }

  const existing = db.prepare("SELECT id FROM users WHERE username=?").get(username);
  if (existing) return res.status(409).json({ error: "این نام کاربری قبلاً ثبت شده است" });

  try {
    const hash = await bcrypt.hash(password, 12);
    const code = randomCode(6);
    const connectCode = randomCode(8);

    const create = db.transaction(() => {
      const result = db.prepare(`
        INSERT INTO users (username,password,referral_code,connect_code)
        VALUES (?,?,?,?)
      `).run(username, hash, code, connectCode);

      const id = Number(result.lastInsertRowid);

      if (inviter && inviter.id !== id) {
        db.prepare(`
          INSERT INTO referrals (inviter_id,invited_id)
          VALUES (?,?)
        `).run(inviter.id, id);
      }

      return id;
    });

    const id = create();
    setSession(res, id);

    await notifyAdmin(
      `ثبت‌نام جدید در CS2 GOLD\nنام کاربری: ${username}\nکد دعوت: ${code}`
    );

    res.json({
      message: "ثبت‌نام با موفقیت انجام شد"
    });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: "ثبت‌نام انجام نشد" });
  }
});

// Login
app.post("/api/login", async (req, res) => {
  const username = String(req.body.username || "").trim();
  const password = String(req.body.password || "");

  const user = db.prepare("SELECT * FROM users WHERE username=?").get(username);

  if (!user || !(await bcrypt.compare(password, user.password))) {
    return res.status(401).json({ error: "نام کاربری یا رمز اشتباه است" });
  }

  setSession(res, user.id);
  res.json({ message: "با موفقیت وارد شدید" });
});

// Current user
app.get("/api/me", auth, (req, res) => {
  const count = db.prepare(`
    SELECT COUNT(*) AS total FROM referrals
    WHERE inviter_id=? AND status='approved'
  `).get(req.user.id).total;

  res.json({
    user: {
      username: req.user.username,
      referralCode: req.user.referral_code,
      approvedInvites: count
    }
  });
});

// Logout
app.post("/api/logout", (req, res) => {
  res.clearCookie("

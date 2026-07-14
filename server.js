require("dotenv").config();

const express = require("express");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { Pool } = require("pg");

const PORT = Number(process.env.PORT) || 3000;
const JWT_SECRET = process.env.JWT_SECRET || "dev-only-secret-change-me";
const JWT_EXPIRES_IN = process.env.JWT_EXPIRES_IN || "1d";
const BCRYPT_ROUNDS = 10;

const pool = new Pool({ connectionString: process.env.DATABASE_URL });
const app = express();

app.use(express.json());

function publicUser(row) {
  return {
    id: row.id,
    email: row.email,
    createdAt: row.created_at,
  };
}

function signToken(user) {
  return jwt.sign(
    { sub: user.id, email: user.email },
    JWT_SECRET,
    { expiresIn: JWT_EXPIRES_IN }
  );
}

function requireAuth(req, res, next) {
  const header = req.headers.authorization || "";
  const [scheme, token] = header.split(" ");

  if (scheme !== "Bearer" || !token) {
    return res.status(401).json({ error: "Unauthorized. Missing or invalid bearer token." });
  }

  try {
    const payload = jwt.verify(token, JWT_SECRET);
    req.user = { id: payload.sub, email: payload.email };
    return next();
  } catch {
    return res.status(401).json({ error: "Unauthorized. Invalid or expired token." });
  }
}

app.get("/health", async (_req, res) => {
  try {
    const { rows } = await pool.query("select now() as now");
    return res.json({ ok: true, databaseTime: rows[0].now });
  } catch (error) {
    return res.status(500).json({ error: error.message });
  }
});

app.post("/register", async (req, res) => {
  try {
    const email = String(req.body?.email || "").trim().toLowerCase();
    const password = String(req.body?.password || "");

    if (!email || !password) {
      return res.status(400).json({ error: "email and password are required" });
    }

    if (password.length < 8) {
      return res.status(400).json({ error: "password must be at least 8 characters" });
    }

    const passwordHash = await bcrypt.hash(password, BCRYPT_ROUNDS);

    const { rows } = await pool.query(
      `insert into users (email, password_hash)
       values ($1, $2)
       returning id, email, created_at`,
      [email, passwordHash]
    );

    const user = publicUser(rows[0]);
    const token = signToken(user);

    return res.status(201).json({ user, token });
  } catch (error) {
    if (error.code === "23505") {
      return res.status(409).json({ error: "email already registered" });
    }
    return res.status(500).json({ error: error.message });
  }
});

app.post("/login", async (req, res) => {
  try {
    const email = String(req.body?.email || "").trim().toLowerCase();
    const password = String(req.body?.password || "");

    if (!email || !password) {
      return res.status(400).json({ error: "email and password are required" });
    }

    const { rows } = await pool.query(
      "select id, email, password_hash, created_at from users where email = $1",
      [email]
    );

    const row = rows[0];
    if (!row) {
      return res.status(401).json({ error: "Invalid email or password" });
    }

    const ok = await bcrypt.compare(password, row.password_hash);
    if (!ok) {
      return res.status(401).json({ error: "Invalid email or password" });
    }

    const user = publicUser(row);
    const token = signToken(user);

    return res.json({ user, token });
  } catch (error) {
    return res.status(500).json({ error: error.message });
  }
});

// Protected: only logged-in users can access current profile.
app.get("/me", requireAuth, async (req, res) => {
  try {
    const { rows } = await pool.query(
      "select id, email, created_at from users where id = $1",
      [req.user.id]
    );

    if (!rows[0]) {
      return res.status(403).json({ error: "Forbidden. User no longer exists." });
    }

    return res.json({ user: publicUser(rows[0]) });
  } catch (error) {
    return res.status(500).json({ error: error.message });
  }
});

// Extra protected example route for reviewers.
app.get("/protected", requireAuth, (req, res) => {
  return res.json({
    message: "You are authenticated.",
    caller: req.user,
  });
});

app.use((_req, res) => {
  res.status(404).json({ error: "Not found" });
});

app.listen(PORT, () => {
  console.log(`Auth server running at http://localhost:${PORT}`);
});

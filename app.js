const express = require("express");
const session = require("express-session");
const helmet = require("helmet");
const crypto = require("node:crypto");
const { DatabaseSync } = require("node:sqlite");
const app = express();
const db = new DatabaseSync(process.env.DB_FILE || "notes.db");
db.exec(`PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, email TEXT UNIQUE NOT NULL, password TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS notes(id INTEGER PRIMARY KEY, owner INTEGER NOT NULL REFERENCES users(id), body TEXT NOT NULL);`);
app.set("view engine", "ejs");
app.use(helmet());
app.use(express.urlencoded({ extended: false, limit: "16kb" }));
app.use(express.static("public"));
app.use(
  session({
    secret:
      process.env.SESSION_SECRET || crypto.randomBytes(32).toString("hex"),
    resave: false,
    saveUninitialized: false,
    cookie: { httpOnly: true, sameSite: "strict", maxAge: 1800000 },
  }),
);
// Log event names only, never passwords or note contents.
function audit(event, req) {
  console.log(
    JSON.stringify({
      time: new Date().toISOString(),
      event,
      user: req.session.user || null,
    }),
  );
}
function hash(password, salt = crypto.randomBytes(16).toString("hex")) {
  return salt + ":" + crypto.scryptSync(password, salt, 64).toString("hex");
}
function valid(password, stored) {
  const candidate = hash(password, stored.split(":")[0]);
  return crypto.timingSafeEqual(Buffer.from(candidate), Buffer.from(stored));
}
app.use((req, res, next) => {
  req.session.csrf ||= crypto.randomBytes(32).toString("hex");
  res.locals.csrf = req.session.csrf;
  res.locals.user = req.session.user;
  res.set("Cache-Control", "no-store");
  if (req.method === "POST" && req.body.csrf !== req.session.csrf) {
    audit("csrf_rejected", req);
    return res.status(403).send("Invalid token");
  }
  next();
});
function auth(req, res, next) {
  if (!req.session.user) return res.redirect("/");
  next();
}
// Display the registration confirmation once.
app.get("/", (req, res) => {
  const registered = req.session.registered === true;
  delete req.session.registered;

  res.render("index", { registered });
});

app.post("/register", (req, res) => {
  const { password } = req.body;

  // Remove extra spaces and normalise the email address.
  const email =
    typeof req.body.email === "string"
      ? req.body.email.trim().toLowerCase()
      : "";

  // Validate the email address.
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ||
      email.length > 254) {
    audit("input_rejected", req);
    return res.status(400).send("Please enter a valid email address.");
  }

  // Validate the password length.
  if (
    typeof password !== "string" ||
    password.length < 12 ||
    password.length > 128
  ) {
    audit("input_rejected", req);
    return res.status(400).send(
      "Password must contain between 12 and 128 characters."
    );
  }

  try {
    // Store the hashed password using a parameterised query.
    db.prepare(
      "INSERT INTO users(email,password) VALUES (?,?)"
    ).run(email, hash(password));

  } catch (e) {
    if (
      e.code === "ERR_SQLITE_ERROR" &&
      String(e.message).includes("UNIQUE")
    ) {
      audit("registration_rejected", req);
      return res.status(409).send("Account already exists.");
    }

    throw e;
  }

  audit("registered", req);

  // Confirm successful registration.
  req.session.registered = true;
  res.redirect("/");
});
const attempts = new Map();
// Limit login attempts to 5 per minute per IP address.
app.post("/login", (req, res) => {
  const { password } = req.body;

  // Apply the same email normalisation used in registration.
  const email =
    typeof req.body.email === "string"
      ? req.body.email.trim().toLowerCase()
      : "";
  const now = Date.now();
  const key = req.ip;
  let entry = attempts.get(key);
  if (!entry || now - entry.start > 60000) {
    entry = { start: now, count: 0 };
    attempts.set(key, entry);
  }
  if (entry.count >= 5) {
    audit("login_limited", req);
    return res.status(429).send("Try again in one minute");
  }
  const u =
    typeof email === "string" &&
    db.prepare("SELECT * FROM users WHERE email=?").get(email);
  if (
    typeof password !== "string" ||
    password.length > 128 ||
    !u ||
    !valid(password, u.password)
  ) {
    entry.count++;
    audit("login_failed", req);
    return res.status(401).send("Invalid credentials");
  }
  attempts.delete(key);
  // Replace the session ID after login.
  req.session.regenerate((err) => {
    if (err) return res.status(500).send("Session error");
    req.session.user = u.id;
    audit("login_success", req);
    res.redirect("/notes");
  });
});

//search functiopnality
app.get("/notes", auth, (req, res) => {
  const q = typeof req.query.q === "string" ? req.query.q.slice(0, 200) : "";
  const notes = db
    .prepare(
      "SELECT id,body FROM notes WHERE owner=? AND body LIKE ? ORDER BY id DESC",
    )
    .all(req.session.user, "%" + q + "%");
  res.render("notes", { notes, q });
});

// Local SQL injection demonstration using fictional data.
app.get("/demo/sql", auth, (req, res) => {
  const demo = new DatabaseSync(":memory:");

  try {
    demo.exec(`
      CREATE TABLE sample_notes (body TEXT);
      INSERT INTO sample_notes VALUES ('University assignment');
      INSERT INTO sample_notes VALUES ('Shopping list');
      INSERT INTO sample_notes VALUES ('Today''s meeting');
    `);

    const search =
      typeof req.query.q === "string" ? req.query.q : "";

    // Compare SQL construction with parameter binding.
    const unsafeQuery =
      "SELECT body FROM sample_notes WHERE body LIKE '%" +
      search + "%'";

    const safeResults = demo
      .prepare("SELECT body FROM sample_notes WHERE body LIKE ?")
      .all("%" + search + "%");

   // Display the difference between the two query methods for commit 10
res.json({
  userInput: search,
  insecureQuery: unsafeQuery,
  secureQuery: "SELECT body FROM sample_notes WHERE body LIKE ?",
  boundParameter: "%" + search + "%",
  secureResults: safeResults,
  resultCount: safeResults.length
});
  } finally {
    demo.close();
  }
});

// Demonstration of the three XSS input contexts.
app.get("/demo/xss", auth, (req, res) => {
  const q =
    typeof req.query.q === "string"
      ? req.query.q.slice(0, 200)
      : "";

  // Get the latest note from the database.
  const note = db.prepare(
    "SELECT body FROM notes WHERE owner=? ORDER BY id DESC LIMIT 1"
  ).get(req.session.user);

  res.render("xss-demo", {
    q,
    sampleNote: note ? note.body : "No notes available"
  });
});
app.post("/notes", auth, (req, res) => {
  const body = req.body.body;
  if (typeof body !== "string" || !body.trim() || body.length > 2000) {
    audit("input_rejected", req);
    return res.status(400).send("Invalid note");
  }
  db.prepare("INSERT INTO notes(owner,body) VALUES (?,?)").run(
    req.session.user,
    body,
  );
  res.redirect("/notes");
});
app.post("/notes/:id/delete", auth, (req, res) => {
  const result = db
    .prepare("DELETE FROM notes WHERE id=? AND owner=?")
    .run(req.params.id, req.session.user);
  if (!result.changes) {
    audit("delete_rejected", req);
    return res.sendStatus(404);
  }
  res.redirect("/notes");
});
app.post("/logout", auth, (req, res) => {
  audit("logout", req);
  req.session.destroy(() => {
    res.clearCookie("connect.sid");
    res.redirect("/");
  });
});
app.use((err, req, res, next) => {
  audit("server_error", req);
  res.status(500).send("Server error");
});
app.listen(Number(process.env.PORT || 3000), "127.0.0.1", () =>
  console.log("SecureNotes listening on localhost"),
);

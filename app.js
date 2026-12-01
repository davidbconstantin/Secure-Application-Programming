const express = require("express");
const session = require("express-session");
const helmet = require("helmet");
const crypto = require("node:crypto");
//commit 8 implemented secure password verification for secure branch
const fs = require("node:fs");
const path = require("node:path");
const { DatabaseSync } = require("node:sqlite");
const app = express();
const db = new DatabaseSync(process.env.DB_FILE || "notes.db");
db.exec(`PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, email TEXT UNIQUE NOT NULL, password TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS notes(id INTEGER PRIMARY KEY, owner INTEGER NOT NULL REFERENCES users(id), body TEXT NOT NULL);`);
app.set("view engine", "ejs");

// Configure HTTP security headers for commit 7 secure branch
app.disable("x-powered-by");

app.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'"],
        styleSrc: ["'self'"],
        imgSrc: ["'self'"],
        objectSrc: ["'none'"],
        frameAncestors: ["'none'"],
        formAction: ["'self'"],
        upgradeInsecureRequests:
          process.env.NODE_ENV === "production" ? [] : null,
      },
    },

    frameguard: {
      action: "deny",
    },

    referrerPolicy: {
      policy: "no-referrer",
    },

    strictTransportSecurity:
      process.env.NODE_ENV === "production",
  })
);
app.use(express.urlencoded({ extended: false, limit: "16kb" }));
app.use(express.static("public"));


// Configure session security for commit 6
app.use(
  session({
    name: "securenotes.sid",
    secret:
      process.env.SESSION_SECRET ||
      crypto.randomBytes(32).toString("hex"),

    resave: false,
    saveUninitialized: false,

    cookie: {
      httpOnly: true,
      sameSite: "strict",
      secure: process.env.NODE_ENV === "production",
      maxAge: 30 * 60 * 1000,
    },
  }),
);
// Log event names only, never passwords or note contents.
// Security logging and monitoring for commit 8.
const logDirectory = path.join(__dirname, "logs");

// Create the log directory if it does not exist.
fs.mkdirSync(logDirectory, { recursive: true });

const logFile = path.join(logDirectory, "security.log");

// Record security events without storing sensitive information commit 8
function audit(event, req) {
  const warningEvents = [
    "login_failed",
    "login_limited",
    "csrf_rejected",
    "access_denied",
    "delete_rejected",
    "input_rejected",
    "registration_rejected"
  ];

  let level = "INFO";

  if (warningEvents.includes(event)) {
    level = "WARN";
  }

  if (event === "server_error" || event === "session_error") {
    level = "ERROR";
  }

  const record = {
    time: new Date().toISOString(),
    level: level,
    event: event,
    user: req.session?.user || null,
    method: req.method
  };

  const message = JSON.stringify(record);

  // Display the security event in the terminal.
  console.log(message);

  // Store the event for later review.
  try {
    fs.appendFileSync(logFile, message + "\n");
  } catch (err) {
    console.error("Security log could not be written");
  }
}

function hash(password, salt = crypto.randomBytes(16).toString("hex")) {
  return salt + ":" + crypto.scryptSync(password, salt, 64).toString("hex");
}
//start of of secure password verification for secure breanch 
// Verify the password against the stored hash.
function valid(password, stored) {
  if (typeof password !== "string" ||
      typeof stored !== "string") {
    return false;
  }

  const parts = stored.split(":");

  // Check that the stored password has a valid format.
  if (
    parts.length !== 2 ||
    !/^[a-f0-9]{32}$/.test(parts[0]) ||
    !/^[a-f0-9]{128}$/.test(parts[1])
  ) {
    return false;
  }

  const candidate = hash(password, parts[0]);

  const candidateBuffer = Buffer.from(candidate);
  const storedBuffer = Buffer.from(stored);

  // Prevent errors caused by different buffer lengths.
  if (candidateBuffer.length !== storedBuffer.length) {
    return false;
  }

  return crypto.timingSafeEqual(candidateBuffer, storedBuffer);
}
//end of secure password verification for secure breanch 

// Generate and validate CSRF tokens for comit 6
app.use((req, res, next) => {

  // Generate a token for the current session.
  if (!req.session.csrf) {
    req.session.csrf = crypto.randomBytes(32).toString("hex");
  }

  res.locals.csrf = req.session.csrf;
  res.locals.user = req.session.user;

  // Prevent sensitive pages from being cached.
  res.set("Cache-Control", "no-store");

  // Validate tokens for requests that modify data.
  const protectedMethods = ["POST", "PUT", "PATCH", "DELETE"];

  if (protectedMethods.includes(req.method)) {
    const token = req.body?.csrf;

    if (
      typeof token !== "string" ||
      token !== req.session.csrf
    ) {
      audit("csrf_rejected", req);
      return res.status(403).send("Invalid CSRF token");
    }
  }

  next();
});
// Verify authentication before accessing protected routes
function auth(req, res, next) {
  const userId = req.session.user;

  // Reject requests without a valid user identifier.
  if (!Number.isSafeInteger(userId) || userId <= 0) {
    audit("access_denied", req);
    return res.redirect("/");
  }

  // Confirm that the authenticated account still exists
  const user = db
    .prepare("SELECT id FROM users WHERE id=?")
    .get(userId);

  if (!user) {
    audit("access_denied", req);
    delete req.session.user;
    return res.redirect("/");
  }

  next();
}
// Display the registration confirmation once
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

  //login validation input for secure branch
  // Validate login details before accessing the database.
if (
  !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ||
  email.length > 254 ||
  typeof password !== "string" ||
  password.length < 12 ||
  password.length > 128
) {
  entry.count++;
  audit("login_failed", req);
  return res.status(401).send("Invalid credentials");
}

// Retrieve the account using a parameterised query.
const u = db
  .prepare("SELECT * FROM users WHERE email=?")
  .get(email);

// Reject incorrect credentials.
if (!u || !valid(password, u.password)) {
  entry.count++;
  audit("login_failed", req);
  return res.status(401).send("Invalid credentials");
}
//end of secure branch login validation input

  attempts.delete(key);
 // Replace the session ID after successful authentication.
req.session.regenerate((err) => {
  if (err) {
    audit("session_error", req);
    return res.status(500).send("Session error");
  }

  req.session.user = u.id;

  // Generate a new CSRF token for the authenticated session.
  req.session.csrf = crypto.randomBytes(32).toString("hex");

     audit("login_success", req);

    res.redirect("/notes");
  });
});

app.get("/notes", auth, (req, res) => {
  const q = typeof req.query.q === "string" ? req.query.q.slice(0, 200) : "";
  const notes = db
    .prepare(
      "SELECT id,body FROM notes WHERE owner=? AND body LIKE ? ORDER BY id DESC",
    )
    .all(req.session.user, "%" + q + "%");
  res.render("notes", { notes, q });
});
//commit 8 implemented secure password verification for secure branch
app.post("/notes", auth, (req, res) => {
  const body = req.body.body;

  if (
    typeof body !== "string" ||
    !body.trim() ||
    body.length > 2000
  ) {
    audit("input_rejected", req);
    return res.status(400).send("Invalid note");
  }

  db.prepare(
    "INSERT INTO notes(owner,body) VALUES (?,?)"
  ).run(req.session.user, body);

  // Record successful note creation.
  audit("note_created", req);

  res.redirect("/notes");
});
// Validate note identifiers and enforce ownership.
app.post("/notes/:id/delete", auth, (req, res) => {
  const noteId = Number(req.params.id);

  // Reject invalid note identifiers.
  if (
    !/^[1-9]\d*$/.test(req.params.id) ||
    !Number.isSafeInteger(noteId)
  ) {
    audit("input_rejected", req);
    return res.status(400).send("Invalid note identifier");
  }

  // Only allow users to delete their own notes.
  const result = db
    .prepare("DELETE FROM notes WHERE id=? AND owner=?")
    .run(noteId, req.session.user);
  //updarting the audit log to record note deletion attempts and rejections for commit 8
 if (!result.changes) {
  audit("delete_rejected", req);
  return res.sendStatus(404);
}

// Record successful note deletion.
audit("note_deleted", req);

res.redirect("/notes");

  res.redirect("/notes");
});
// Destroy the authenticated session when the user logs out for commit 6
app.post("/logout", auth, (req, res) => {
  audit("logout", req);

  req.session.destroy((err) => {
    if (err) {
      return res.status(500).send("Logout failed");
    }

    // Remove the session cookie from the browser.
    res.clearCookie("securenotes.sid", {
      httpOnly: true,
      sameSite: "strict",
      secure: process.env.NODE_ENV === "production",
    });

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

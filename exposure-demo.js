const crypto = require("node:crypto");
const { DatabaseSync } = require("node:sqlite");

// Use an isolated database containing fictional data.
const demo = new DatabaseSync(":memory:");

demo.exec(`
    CREATE TABLE insecure_users (
        email TEXT,
        password TEXT
    );

    CREATE TABLE secure_users (
        email TEXT,
        password TEXT
    );
`);

const email = "fictional@example.com";
const password = "DemoPassword123";

// Demonstrate insecure plaintext password storage.
demo.prepare(
    "INSERT INTO insecure_users VALUES (?, ?)"
).run(email, password);

// Demonstrate secure password storage.
const salt = crypto.randomBytes(16).toString("hex");

const hashedPassword =
    salt + ":" +
    crypto.scryptSync(password, salt, 64).toString("hex");

demo.prepare(
    "INSERT INTO secure_users VALUES (?, ?)"
).run(email, hashedPassword);

// Compare the stored database records.
console.log("INSECURE PASSWORD STORAGE");
console.table(
    demo.prepare("SELECT * FROM insecure_users").all()
);

console.log("SECURE PASSWORD STORAGE");
console.table(
    demo.prepare("SELECT * FROM secure_users").all()
);

demo.close();
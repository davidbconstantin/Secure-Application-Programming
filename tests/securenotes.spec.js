const { test, expect } = require("@playwright/test");
const crypto = require("node:crypto");

const password = "TestPassword123";

// Generate a unique email for each test account.
function newEmail() {
  return `test-${crypto.randomUUID()}@example.com`;
}

// Retrieve the CSRF token from a page.
async function getToken(page) {
  return await page
    .locator('input[name="csrf"]')
    .first()
    .inputValue();
}

// Register a test account.
async function register(page, email) {
  await page.goto("/");
  const csrf = await getToken(page);

  return await page.request.post("/register", {
    form: { email, password, csrf },
    maxRedirects: 0,
  });
}

// Log in using a test account.
async function login(page, email) {
  await page.goto("/");
  const csrf = await getToken(page);

  const response = await page.request.post("/login", {
    form: { email, password, csrf },
    maxRedirects: 0,
  });

  expect(response.status()).toBe(302);
  await page.goto("/notes");
}

// Create an authenticated test account.
async function createUser(page) {
  const email = newEmail();

  const response = await register(page, email);
  expect(response.status()).toBe(302);

  await login(page, email);

  return email;
}

// Create a note for the current user.
async function createNote(page, body) {
  const csrf = await getToken(page);

  const response = await page.request.post("/notes", {
    form: { body, csrf },
    maxRedirects: 0,
  });

  expect(response.status()).toBe(302);
  await page.goto("/notes");
}

// Retrieve the deletion route for a specific note.
async function getDeleteRoute(page, body) {
  return await page
    .locator("article")
    .filter({ hasText: body })
    .locator('form[action$="/delete"]')
    .getAttribute("action");
}


// AT01 - Successful registration
test("AT01 - Register a new account", async ({ page }) => {
  const response = await register(page, newEmail());

  expect(response.status()).toBe(302);

  await page.goto("/");
  await expect(page.locator("body"))
    .toContainText("Account created successfully");
});


// AT02 - Successful login
test("AT02 - Successful login", async ({ page }) => {
  await createUser(page);

  await expect(page).toHaveURL(/\/notes$/);
});


// AT03 - Incorrect password
test("AT03 - Reject incorrect password", async ({ page }) => {
  const email = newEmail();
  await register(page, email);

  await page.goto("/");
  const csrf = await getToken(page);

  const response = await page.request.post("/login", {
    form: {
      email,
      password: "WrongPassword123",
      csrf,
    },
  });

  expect(response.status()).toBe(401);
  expect(await response.text())
    .toContain("Invalid credentials");
});


// AT04 - Note creation
test("AT04 - Create a note", async ({ page }) => {
  await createUser(page);
  await createNote(page, "Automated test note");

  await expect(page.locator("article"))
    .toContainText("Automated test note");
});


// AT05 - Note search
test("AT05 - Search notes", async ({ page }) => {
  await createUser(page);

  await createNote(page, "Shopping list");
  await createNote(page, "University assignment");

  await page.goto("/notes?q=Shopping");

  await expect(page.locator("article"))
    .toContainText("Shopping list");

  await expect(page.locator("article"))
    .not.toContainText("University assignment");
});


// AT06 - User data isolation
test("AT06 - Isolate user notes", async ({ page, browser }) => {
  await createUser(page);
  await createNote(page, "Account A private note");

  const contextB = await browser.newContext();
  const pageB = await contextB.newPage();

  try {
    await createUser(pageB);

    await expect(pageB.locator("body"))
      .not.toContainText("Account A private note");
  } finally {
    await contextB.close();
  }
});


// AT07 - Unauthorised deletion
test("AT07 - Reject unauthorised deletion", async ({
  page,
  browser,
}) => {
  await createUser(page);
  await createNote(page, "Protected private note");

  const route = await getDeleteRoute(
    page,
    "Protected private note"
  );

  const contextB = await browser.newContext();
  const pageB = await contextB.newPage();

  try {
    await createUser(pageB);
    const csrf = await getToken(pageB);

    const response = await pageB.request.post(route, {
      form: { csrf },
      maxRedirects: 0,
    });

    expect(response.status()).toBe(404);

    // Confirm the original note was not deleted.
    await page.reload();

    await expect(page.locator("article"))
      .toContainText("Protected private note");
  } finally {
    await contextB.close();
  }
});


// AT08 - Invalid note identifier
test("AT08 - Reject invalid note ID", async ({ page }) => {
  await createUser(page);
  const csrf = await getToken(page);

  const response = await page.request.post(
    "/notes/abc/delete",
    {
      form: { csrf },
      maxRedirects: 0,
    }
  );

  expect(response.status()).toBe(400);
});


// AT09 - Authorised deletion
test("AT09 - Delete own note", async ({ page }) => {
  await createUser(page);
  await createNote(page, "Note to delete");

  const route = await getDeleteRoute(
    page,
    "Note to delete"
  );

  const csrf = await getToken(page);

  const response = await page.request.post(route, {
    form: { csrf },
    maxRedirects: 0,
  });

  expect(response.status()).toBe(302);

  await page.goto("/notes");

  await expect(page.locator("article")
    .filter({ hasText: "Note to delete" }))
    .toHaveCount(0);
});


// AT10 - Invalid CSRF token
test("AT10 - Reject invalid CSRF token", async ({ page }) => {
  await createUser(page);

  const response = await page.request.post("/notes", {
    form: {
      body: "Rejected note",
      csrf: "invalid-token",
    },
    maxRedirects: 0,
  });

  expect(response.status()).toBe(403);

  await page.reload();

  await expect(page.locator("article")
    .filter({ hasText: "Rejected note" }))
    .toHaveCount(0);
});


// AT11 - Logout
test("AT11 - Terminate session on logout", async ({ page }) => {
  await createUser(page);
  const csrf = await getToken(page);

  const response = await page.request.post("/logout", {
    form: { csrf },
    maxRedirects: 0,
  });

  expect(response.status()).toBe(302);

  await page.goto("/notes");

  await expect(page).toHaveURL(
    "http://127.0.0.1:3001/"
  );
});


// AT12 - Unauthenticated access
test("AT12 - Reject unauthenticated access", async ({
  page,
}) => {
  await page.goto("/notes");

  await expect(page).toHaveURL(
    "http://127.0.0.1:3001/"
  );
});
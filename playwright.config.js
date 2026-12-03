const { defineConfig } = require("@playwright/test");

module.exports = defineConfig({
  testDir: "./tests",
  timeout: 30000,

  // Run tests one at a time.
  workers: 1,

  reporter: "list",

  use: {
    baseURL: "http://127.0.0.1:3001",
    browserName: "chromium",
    headless: true,
  },

  // Start a separate application instance for testing.
  webServer: {
    command: "node app.js",
    url: "http://127.0.0.1:3001",
    reuseExistingServer: false,

    env: {
      PORT: "3001",
      DB_FILE: ":memory:",
      NODE_ENV: "test",
    },
  },
});
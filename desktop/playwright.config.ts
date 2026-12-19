import { defineConfig } from "@playwright/test"

export default defineConfig({
  testDir: "./tests",
  use: {
    browserName: "chromium",
    launchOptions: {executablePath: process.env.LAB_TEST_CHROMIUM},
    baseURL: "http://127.0.0.1:1421",
    viewport: {width: 1240, height: 820}
  },
  webServer: {command: "npm run dev -- --port 1421", url: "http://127.0.0.1:1421"},
})


// SPDX-License-Identifier: AGPL-3.0-or-later
import { defineConfig } from "@playwright/test";

const PORT = 8787;

export default defineConfig({
  testDir: "browser",
  outputDir: "build/browser-results",
  forbidOnly: true,
  reporter: "line",
  use: {
    baseURL: `http://127.0.0.1:${PORT}`,
    // The Chrome of the machine: nothing to download.
    channel: "chrome",
  },
  webServer: {
    command: `python3 -m http.server ${PORT} --bind 127.0.0.1 --directory dist`,
    url: `http://127.0.0.1:${PORT}/index.html`,
    reuseExistingServer: false,
  },
});

// System Chromium through playwright-core, signed in as the demo Admin User.
import { existsSync } from "node:fs";
import { join } from "node:path";
import { chromium } from "playwright-core";
import { freePort, UsageError } from "./runtime.mjs";
import { mockBrowser } from "./seed.mjs";

const CHROMIUM_PATHS = ["/usr/bin/chromium-browser", "/usr/bin/chromium", "/usr/bin/google-chrome"];

function launchOptions() {
  const { CHROME_BIN } = process.env;
  const executablePath = CHROME_BIN || CHROMIUM_PATHS.find(existsSync);
  if (!executablePath || !existsSync(executablePath)) {
    throw new UsageError(`no Chromium at ${CHROME_BIN || CHROMIUM_PATHS.join(", ")}; install one or set CHROME_BIN`);
  }
  // The harness handles signals itself, so that the browser closes before the server.
  return { executablePath, headless: true, handleSIGINT: false, handleSIGTERM: false, handleSIGHUP: false };
}

export async function launchBrowser(runtime) {
  const browser = await chromium.launch(launchOptions());
  runtime.onCleanup(() => browser.close());
  return browser;
}

/** What makes pages render the same everywhere: no animation, one timezone and one language. */
function contextOptions({ viewport, theme = "light", scale = 1 }) {
  return {
    viewport,
    colorScheme: theme, // the UI follows the system theme until a User picks another
    deviceScaleFactor: scale,
    reducedMotion: "reduce",
    timezoneId: "UTC",
    locale: "en-US",
  };
}

async function prepare(context, { origin, profile, session }) {
  context.setDefaultTimeout(15_000);
  if (session) {
    await context.addCookies([{ name: "mast_session", value: session, url: origin, httpOnly: true, sameSite: "Lax" }]);
  }
  await mockBrowser(context, profile);
}

/** A separate browser session. Without `session` it is signed out. */
export async function newContext(browser, site, options) {
  const context = await browser.newContext(contextOptions(options));
  await prepare(context, site);
  return context;
}

/** Chromium other tools can attach to. Its default context is the signed-in one they get. */
export async function launchDebuggable(runtime, site, options) {
  const port = await freePort();
  const context = await chromium.launchPersistentContext(join(runtime.workDir, "chromium"), {
    ...launchOptions(),
    ...contextOptions(options),
    args: [`--remote-debugging-port=${port}`],
  });
  runtime.onCleanup(() => context.close());
  await prepare(context, site);
  const cdpUrl = `http://127.0.0.1:${port}`;
  const version = await fetch(`${cdpUrl}/json/version`);
  if (!version.ok) throw new Error(`Chromium does not answer on its debugging port: ${version.status}`);
  return { page: context.pages()[0] ?? (await context.newPage()), cdpUrl };
}

/**
 * Opens a page and waits until it shows its content: a heading, `shows` if given, nothing
 * still loading, and fonts. `networkidle` would never come, because the Approval Request
 * stream stays open.
 */
export async function open(page, url, { shows } = {}) {
  await page.goto(url);
  await page.getByRole("heading", { level: 1 }).first().waitFor();
  if (shows) await page.getByText(shows).filter({ visible: true }).first().waitFor();
  await page.waitForFunction(() => !document.querySelector('[aria-busy="true"], .animate-spin, .animate-pulse'));
  await page.evaluate(async () => {
    await document.fonts.ready;
  });
}

#!/usr/bin/env node
// Runs the built Web UI against a real, seeded `mast serve --ui-dir` in headless Chromium.
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { parseArgs } from "node:util";
import { audit } from "./harness/audit.mjs";
import { launchBrowser, launchDebuggable, open } from "./harness/browser.mjs";
import { REPO_ROOT, Runtime, startServer, UsageError } from "./harness/runtime.mjs";
import { takeScreenshots } from "./harness/screenshots.mjs";
import { ADMIN, SEED_NAMES, seed } from "./harness/seed.mjs";

const HELP = `Usage: node scripts/ui-harness.mjs <mode> [options]

Needs \`cargo build --locked -p mast\`, \`pnpm --dir web build\`, and a system Chromium.

Modes:
  --audit              Check key pages for errors, overflow, small targets and hidden focus,
                       on desktop and mobile, light and dark. Exits 1 if anything is found.
    --route <path>     Check only this page
    --shots-dir <dir>  Also save a screenshot of every page checked
  --screenshots        Take the public light-mode screenshots
    --out-dir <dir>    Where to write them (default: a new temp directory)
    --write-docs       Overwrite the tracked ones in docs/screenshots
  --serve-only         Keep the server and a signed-in Chromium running until SIGINT or SIGTERM
    --json             Print { url, cdpUrl, user, workDir } as one line of JSON

Options:
  --seed <name>        ${SEED_NAMES.join(", ")} (default: v1-demo)
  -h, --help           Show this help

Environment: MAST_BIN (mast binary), CHROME_BIN (Chromium binary), CARGO_TARGET_DIR.
Sign in by hand as ${ADMIN.username} with password ${ADMIN.password}.
`;

const MODES = { audit: runAudit, screenshots: runScreenshots, "serve-only": runServeOnly };
const MODE_OPTIONS = {
  route: "audit",
  "shots-dir": "audit",
  "out-dir": "screenshots",
  "write-docs": "screenshots",
  json: "serve-only",
};

function parseCommandLine() {
  let values;
  try {
    ({ values } = parseArgs({
      options: {
        audit: { type: "boolean" },
        screenshots: { type: "boolean" },
        "serve-only": { type: "boolean" },
        json: { type: "boolean" },
        "write-docs": { type: "boolean" },
        route: { type: "string" },
        "shots-dir": { type: "string" },
        "out-dir": { type: "string" },
        seed: { type: "string", default: "v1-demo" },
        help: { type: "boolean", short: "h" },
      },
    }));
  } catch (error) {
    throw new UsageError(error.message);
  }
  if (values.help) return { help: true };
  const modes = Object.keys(MODES).filter((mode) => values[mode]);
  if (modes.length !== 1) throw new UsageError("choose one of --audit, --screenshots or --serve-only");
  for (const [option, mode] of Object.entries(MODE_OPTIONS)) {
    if (values[option] !== undefined && mode !== modes[0]) throw new UsageError(`--${option} needs --${mode}`);
  }
  if (!SEED_NAMES.includes(values.seed)) throw new UsageError(`--seed must be one of ${SEED_NAMES.join(", ")}`);
  if (values.route !== undefined && !/^\/(?!\/)/.test(values.route)) {
    throw new UsageError("--route must be a path on the server, such as /services");
  }
  if (values["out-dir"] && values["write-docs"]) throw new UsageError("--out-dir and --write-docs exclude each other");
  return { mode: modes[0], values };
}

/** Paths are relative to where the User ran pnpm, which itself moves to `web`. */
const userPath = (path) => resolve(process.env.INIT_CWD ?? process.cwd(), path);

async function runAudit(runtime, site, { values, pendingApprovalId }) {
  const browser = await launchBrowser(runtime);
  const shotsDir = values["shots-dir"] && userPath(values["shots-dir"]);
  const pages = await audit(browser, site, { route: values.route, shotsDir, pendingApprovalId });
  const failed = pages.filter((page) => page.findings.length > 0);
  for (const { route, viewport, theme, findings } of failed) {
    console.log(`FAIL ${route} (${viewport}, ${theme})`);
    for (const { check, detail } of findings) console.log(`  ${check}: ${detail}`);
  }
  const findings = failed.reduce((total, page) => total + page.findings.length, 0);
  console.log(`ui-audit: ${pages.length - failed.length}/${pages.length} page checks passed, ${findings} finding(s)`);
  const known = pages.reduce((total, page) => total + page.known, 0);
  if (known > 0) console.log(`ui-audit: ${known} known small target(s) not counted, see KNOWN_SMALL_TARGETS`);
  if (shotsDir) console.log(`ui-audit: screenshots in ${shotsDir}`);
  return failed.length > 0 ? 1 : 0;
}

async function runScreenshots(runtime, site, { values, admin }) {
  const browser = await launchBrowser(runtime);
  const outDir = values["write-docs"]
    ? join(REPO_ROOT, "docs/screenshots")
    : values["out-dir"]
      ? userPath(values["out-dir"])
      : await mkdtemp(join(tmpdir(), "mast-screenshots-"));
  for (const path of await takeScreenshots(browser, site, { outDir, admin })) console.log(path);
  return 0;
}

async function runServeOnly(runtime, site, { values, stopped }) {
  const { page, cdpUrl } = await launchDebuggable(runtime, site, { viewport: { width: 1440, height: 900 } });
  await open(page, `${site.origin}/services`, { shows: "GitHub MCP" });
  const info = { url: site.origin, cdpUrl, user: ADMIN.username, workDir: runtime.workDir };
  if (values.json) console.log(JSON.stringify(info));
  else console.log(`MAST ${info.url} as ${info.user}\nCDP  ${info.cdpUrl}\nData ${info.workDir}\nCtrl-C stops it.`);
  await stopped;
  return 0;
}

async function main() {
  const { help, mode, values } = parseCommandLine();
  if (help) {
    console.log(HELP);
    return 0;
  }
  const stopped = new Promise((done) => {
    for (const signal of ["SIGINT", "SIGTERM", "SIGHUP"]) process.on(signal, () => done(signal));
  });
  const runtime = await Runtime.create();
  const run = async () => {
    const origin = await startServer(runtime);
    const { admin, pendingApprovalId } = await seed(runtime, origin, values.seed);
    const site = { origin, profile: values.seed, session: admin.cookie };
    return MODES[mode](runtime, site, { values, admin, pendingApprovalId, stopped });
  };
  // Stopping is how --serve-only ends, but cuts the other modes short.
  const interrupted = stopped.then(() => (mode === "serve-only" ? 0 : 130));
  try {
    return await Promise.race([run(), interrupted]);
  } finally {
    await runtime.cleanup();
  }
}

try {
  process.exitCode = await main();
} catch (error) {
  const usage = error instanceof UsageError;
  console.error(`ui-harness: ${usage ? error.message : error.stack}`);
  process.exitCode = usage ? 2 : 1;
}
// Work cut short by a signal may still hold handles open.
process.exit();

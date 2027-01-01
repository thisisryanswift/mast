// Everything a harness run owns: a temp directory, loopback servers, and a browser. One
// `cleanup()` ends all of it, in reverse order of creation.
import { spawn } from "node:child_process";
import { once } from "node:events";
import { existsSync, readFileSync, rmSync } from "node:fs";
import { mkdtemp } from "node:fs/promises";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";

export const REPO_ROOT = resolve(fileURLToPath(new URL("../../..", import.meta.url)));
export const UI_DIST = join(REPO_ROOT, "web/apps/ui/dist");

const START_TIMEOUT_MS = 30_000;
const STOP_TIMEOUT_MS = 5_000;

/** A mistake the caller can fix, reported without a stack trace. */
export class UsageError extends Error {}

export class Runtime {
  #cleanups = [];
  #closing;
  #children = new Set();
  workDir;

  static async create() {
    const runtime = new Runtime();
    runtime.workDir = await mkdtemp(join(tmpdir(), "mast-ui-harness-"));
    runtime.onCleanup(() => runtime.#removeWorkDir());
    // Last resort if the process ends without `cleanup()`, e.g. on an uncaught exception.
    process.on("exit", () => {
      for (const child of runtime.#children) child.kill("SIGKILL");
      runtime.#removeWorkDir();
    });
    return runtime;
  }

  #removeWorkDir() {
    rmSync(this.workDir, { recursive: true, force: true, maxRetries: 3 });
  }

  onCleanup(action) {
    this.#cleanups.push(action);
  }

  cleanup() {
    this.#closing ??= (async () => {
      for (const action of this.#cleanups.reverse()) {
        try {
          await action();
        } catch (error) {
          process.stderr.write(`ui-harness: cleanup failed: ${error.message}\n`);
        }
      }
    })();
    return this.#closing;
  }

  /** Starts `mast <args>` and resolves with its stdout so far once a line matches `ready`. */
  async startMast(args, ready) {
    const child = spawn(mastBinary(), args, {
      cwd: this.workDir,
      env: mastEnvironment(),
      stdio: ["ignore", "pipe", "pipe"],
    });
    this.#children.add(child);
    const exited = once(child, "exit").finally(() => this.#children.delete(child));
    this.onCleanup(() => stop(child, exited));

    let stderr = "";
    child.stderr.setEncoding("utf8").on("data", (chunk) => {
      stderr = (stderr + chunk).slice(-4_000);
    });
    const stdout = [];
    const started = new Promise((done) => {
      // Keeps reading after `ready`, so that the child never blocks on a full pipe.
      createInterface({ input: child.stdout }).on("line", (line) => {
        stdout.push(line);
        if (ready.test(line)) done();
      });
    });
    const failed = exited.then(([code]) => {
      throw new Error(`mast ${args[0]} exited with code ${code} before it was ready\n${stderr}`);
    });
    await withTimeout(Promise.race([started, failed]), START_TIMEOUT_MS, `mast ${args[0]} did not start`);
    return stdout.join("\n");
  }
}

async function stop(child, exited) {
  if (child.exitCode !== null || child.signalCode !== null) return;
  child.kill("SIGTERM");
  await withTimeout(exited, STOP_TIMEOUT_MS, "mast ignored SIGTERM").catch(() => {
    child.kill("SIGKILL");
    return exited;
  });
}

async function withTimeout(promise, ms, message) {
  const signal = AbortSignal.timeout(ms);
  const expired = once(signal, "abort").then(() => {
    throw new Error(`${message} within ${ms / 1000}s`);
  });
  return Promise.race([promise, expired]);
}

/** An OS-assigned loopback port that was free a moment ago. */
export async function freePort() {
  const server = createServer().listen(0, "127.0.0.1");
  await once(server, "listening");
  const { port } = server.address();
  server.close();
  await once(server, "close");
  return port;
}

function mastBinary() {
  const target = process.env.CARGO_TARGET_DIR
    ? resolve(REPO_ROOT, process.env.CARGO_TARGET_DIR)
    : join(REPO_ROOT, "target");
  const candidates = process.env.MAST_BIN
    ? [resolve(process.env.INIT_CWD ?? process.cwd(), process.env.MAST_BIN)]
    : [join(target, "debug/mast"), join(target, "release/mast")];
  const found = candidates.find(existsSync);
  if (!found) {
    throw new UsageError(
      `no mast binary at ${candidates.join(" or ")}; run \`cargo build --locked -p mast\` or set MAST_BIN`,
    );
  }
  return found;
}

/** The caller's own MAST_* settings (database, OIDC, ...) must not reach a throwaway server. */
function mastEnvironment() {
  const env = Object.fromEntries(Object.entries(process.env).filter(([name]) => !name.startsWith("MAST_")));
  return { ...env, RUST_LOG: "warn" };
}

export function requireBuiltUi() {
  const index = join(UI_DIST, "index.html");
  // Without a web build, `cargo build` leaves a placeholder page that loads no scripts.
  if (!existsSync(index) || !readFileSync(index, "utf8").includes("<script")) {
    throw new UsageError(`the Web UI is not built in ${UI_DIST}; run \`pnpm --dir web build\``);
  }
}

/** Starts `mast serve --ui-dir` on a fresh database and returns its origin. */
export async function startServer(runtime) {
  requireBuiltUi();
  const origin = `http://127.0.0.1:${await freePort()}`;
  await runtime.startMast(
    [
      "serve",
      ...["--bind", new URL(origin).host],
      ...["--public-url", origin],
      ...["--db", join(runtime.workDir, "mast.db")],
      ...["--host-key", join(runtime.workDir, "mast-host.key")],
      ...["--ui-dir", UI_DIST],
      // Calls that need approval return at once and leave their Approval Request pending.
      ...["--jit-hold-secs", "0"],
    ],
    /^MAST listening on /,
  );
  return origin;
}

/** Starts the demo OAuth 2.1 MCP upstream and ntfy receiver. */
export async function startDemoUpstream(runtime) {
  const output = await runtime.startMast(
    ["demo-upstream", "--bind", "127.0.0.1:0", "--ntfy-bind", "127.0.0.1:0"],
    /^Demo ntfy alerts feed:/,
  );
  const url = (label) => {
    const line = output.split("\n").find((candidate) => candidate.startsWith(label));
    if (!line) throw new Error(`mast demo-upstream did not print "${label}"`);
    return line.slice(line.indexOf("http")).trim();
  };
  return {
    mcpUrl: url("Demo OAuth 2.1 MCP upstream (Streamable HTTP)"),
    ntfyUrl: url("Demo ntfy receiver"),
  };
}

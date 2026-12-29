import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { createWriteStream, existsSync, mkdtempSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  DEMO_CASE_DIR,
  DEMO_CASE_NAME,
  REPO_ROOT,
  WEB_ROOT,
  writeRuntimeState,
} from "./runtime";

const HEALTH_TIMEOUT_MS = 30_000;
const HEALTH_POLL_MS = 100;

function runChecked(command: string, args: string[], cwd: string, env: NodeJS.ProcessEnv): void {
  const result = spawnSync(command, args, {
    cwd,
    env,
    stdio: "inherit",
  });
  if (result.status !== 0) {
    throw new Error(`${command} ${args.join(" ")} failed with status ${result.status ?? "null"}`);
  }
}

function isolatedEnv(dataDir: string, configPath: string): NodeJS.ProcessEnv {
  return {
    ...process.env,
    BASTION_DATA_DIR: dataDir,
    OS_INT_DATA_DIR: dataDir,
    BASTION_CONFIG: configPath,
    OS_INT_CONFIG: configPath,
    CI: process.env.CI ?? "1",
  };
}

function resolveBinaryPath(): string {
  const override = process.env.BASTION_E2E_BIN?.trim();
  if (override) {
    return override;
  }
  return join(REPO_ROOT, "target", "release", "bastion");
}

function ensureBuilt(binaryPath: string): void {
  if (process.env.BASTION_E2E_SKIP_BUILD === "1") {
    if (!existsSync(binaryPath)) {
      throw new Error(`BASTION_E2E_SKIP_BUILD=1 but binary is missing: ${binaryPath}`);
    }
    return;
  }
  runChecked("npm", ["run", "build"], WEB_ROOT, process.env);
  runChecked("cargo", ["build", "--release", "--bin", "bastion"], REPO_ROOT, process.env);
  if (!existsSync(binaryPath)) {
    throw new Error(`release binary was not produced at ${binaryPath}`);
  }
}

async function allocateLoopbackPort(): Promise<number> {
  return await new Promise((resolve, reject) => {
    const server = createServer();
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      if (!address || typeof address === "string") {
        server.close();
        reject(new Error("could not allocate a loopback port"));
        return;
      }
      const port = address.port;
      server.close((error) => {
        if (error) {
          reject(error);
          return;
        }
        resolve(port);
      });
    });
    server.on("error", reject);
  });
}

async function waitForHealth(baseURL: string, logPath: string): Promise<void> {
  const deadline = Date.now() + HEALTH_TIMEOUT_MS;
  let lastError = "health check has not run";
  while (Date.now() < deadline) {
    try {
      const response = await fetch(`${baseURL}/health`);
      if (response.ok) {
        return;
      }
      lastError = `HTTP ${response.status}`;
    } catch (error) {
      lastError = error instanceof Error ? error.message : String(error);
    }
    await new Promise((resolve) => {
      setTimeout(resolve, HEALTH_POLL_MS);
    });
  }
  throw new Error(`bastion ui did not become healthy at ${baseURL}/health: ${lastError}. See ${logPath}`);
}

function spawnUi(options: {
  binaryPath: string;
  dataDir: string;
  configPath: string;
  bind: string;
  logPath: string;
}): ChildProcess {
  const log = createWriteStream(options.logPath, { flags: "a" });
  const child = spawn(
    options.binaryPath,
    [
      "--data-dir",
      options.dataDir,
      "--config",
      options.configPath,
      "ui",
      "--bind",
      options.bind,
      "--case",
      DEMO_CASE_NAME,
      "--no-open",
      "--token",
      "bastion-e2e-token",
    ],
    {
      cwd: REPO_ROOT,
      env: isolatedEnv(options.dataDir, options.configPath),
      detached: true,
      stdio: ["ignore", "pipe", "pipe"],
    },
  );
  child.stdout?.pipe(log);
  child.stderr?.pipe(log);
  child.unref();
  return child;
}

export default async function globalSetup(): Promise<void> {
  const binaryPath = resolveBinaryPath();
  ensureBuilt(binaryPath);

  const dataDir = mkdtempSync(join(tmpdir(), "bastion-e2e-"));
  const configPath = join(dataDir, "config.toml");
  writeFileSync(configPath, "# throwaway Bastion e2e config\n", "utf8");

  runChecked(
    binaryPath,
    ["--data-dir", dataDir, "--config", configPath, "import", DEMO_CASE_DIR],
    REPO_ROOT,
    isolatedEnv(dataDir, configPath),
  );

  const port = await allocateLoopbackPort();
  const bind = `127.0.0.1:${port}`;
  const baseURL = `http://${bind}`;
  const logPath = join(dataDir, "bastion-ui.log");
  const child = spawnUi({ binaryPath, dataDir, configPath, bind, logPath });
  if (child.pid === undefined) {
    throw new Error("failed to start bastion ui");
  }

  try {
    await waitForHealth(baseURL, logPath);
  } catch (error) {
    try {
      process.kill(-child.pid, "SIGTERM");
    } catch {
      child.kill("SIGTERM");
    }
    throw error;
  }

  writeRuntimeState({
    baseURL,
    dataDir,
    configPath,
    pid: child.pid,
    binaryPath,
    logPath,
    caseName: DEMO_CASE_NAME,
  });
  process.env.BASTION_E2E_BASE_URL = baseURL;
}

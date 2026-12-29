import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

export type E2eRuntimeState = {
  baseURL: string;
  dataDir: string;
  configPath: string;
  pid: number;
  binaryPath: string;
  logPath: string;
  caseName: string;
};

const E2E_DIR = dirname(fileURLToPath(import.meta.url));

export const REPO_ROOT = join(E2E_DIR, "..", "..");
export const WEB_ROOT = join(E2E_DIR, "..");
export const RUNTIME_DIR = join(E2E_DIR, ".runtime");
export const STATE_PATH = join(RUNTIME_DIR, "state.json");
export const DEMO_CASE_NAME = "Example Corp";
export const DEMO_CASE_DIR = join(REPO_ROOT, "examples", "demo-case");

export function ensureRuntimeDir(): void {
  mkdirSync(RUNTIME_DIR, { recursive: true });
}

export function writeRuntimeState(state: E2eRuntimeState): void {
  ensureRuntimeDir();
  writeFileSync(STATE_PATH, `${JSON.stringify(state, null, 2)}\n`, "utf8");
}

export function readRuntimeState(): E2eRuntimeState {
  const raw = readFileSync(STATE_PATH, "utf8");
  return JSON.parse(raw) as E2eRuntimeState;
}

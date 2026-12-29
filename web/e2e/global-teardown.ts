import { existsSync, rmSync } from "node:fs";
import { readRuntimeState } from "./runtime";

function stopProcess(pid: number): void {
  try {
    process.kill(-pid, "SIGTERM");
  } catch {
    try {
      process.kill(pid, "SIGTERM");
    } catch {
      return;
    }
  }
}

export default async function globalTeardown(): Promise<void> {
  let state;
  try {
    state = readRuntimeState();
  } catch {
    return;
  }
  stopProcess(state.pid);
  if (existsSync(state.dataDir) && state.dataDir.includes("bastion-e2e-")) {
    rmSync(state.dataDir, { recursive: true, force: true });
  }
}

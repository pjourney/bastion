import type { AppView } from "../../api/types";
import { CORE_HUBS } from "../../components/leftRailGroups";
import { prefetchStudio } from "./studioRegistry";

export function focusedHubStudioIds(): AppView[] {
  const seen = new Set<AppView>();
  const ordered: AppView[] = [];
  for (const hub of CORE_HUBS) {
    for (const studioId of hub.memberStudioIds) {
      if (seen.has(studioId)) {
        continue;
      }
      seen.add(studioId);
      ordered.push(studioId);
    }
  }
  return ordered;
}

export function prefetchFocusedHubStudios(except: readonly AppView[] = []): void {
  const skip = new Set(except);
  for (const studioId of focusedHubStudioIds()) {
    if (skip.has(studioId)) {
      continue;
    }
    prefetchStudio(studioId);
  }
}

type IdleHandle = number;

function requestIdle(callback: () => void): IdleHandle {
  if (typeof window.requestIdleCallback === "function") {
    return window.requestIdleCallback(() => {
      callback();
    });
  }
  return window.setTimeout(callback, 1);
}

function cancelIdle(handle: IdleHandle): void {
  if (typeof window.cancelIdleCallback === "function") {
    window.cancelIdleCallback(handle);
    return;
  }
  window.clearTimeout(handle);
}

export function scheduleIdleStudioPrefetch(except: readonly AppView[] = []): () => void {
  const handle = requestIdle(() => {
    prefetchFocusedHubStudios(except);
  });
  return () => {
    cancelIdle(handle);
  };
}

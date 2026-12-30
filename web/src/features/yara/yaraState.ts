/** Pure helpers for the YARA-style signature hunting studio. */

import type { YaraIoc, YaraMatchedRule, YaraScanReport, YaraStringHit } from "../../api/types";
import { PALETTE } from "../../styles/palette";

export type YaraStudioPane = "rules" | "matches" | "context";

export const YARA_SEVERITY_TONES: Record<string, { fg: string; bg: string; border: string }> = {
  critical: { fg: PALETTE.danger, bg: PALETTE.dangerSoft, border: PALETTE.dangerBorder },
  high: { fg: PALETTE.danger, bg: PALETTE.dangerSoft, border: PALETTE.dangerBorder },
  medium: { fg: PALETTE.warning, bg: PALETTE.warningSoft, border: PALETTE.warningBorder },
  low: { fg: PALETTE.accentText, bg: PALETTE.accentSoft, border: PALETTE.accentFocus },
  info: { fg: PALETTE.textMuted, bg: "rgba(156, 166, 184, 0.12)", border: "rgba(156, 166, 184, 0.28)" },
};

const INFO_TONE = {
  fg: PALETTE.textMuted,
  bg: "rgba(156, 166, 184, 0.12)",
  border: "rgba(156, 166, 184, 0.28)",
};

export function severityTone(severity: string): { fg: string; bg: string; border: string } {
  return YARA_SEVERITY_TONES[severity.toLowerCase()] ?? INFO_TONE;
}

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  const chunk = 0x8000;
  for (let index = 0; index < bytes.length; index += chunk) {
    const slice = bytes.subarray(index, index + chunk);
    binary += String.fromCharCode(...slice);
  }
  return btoa(binary);
}

export function findMatchedRule(
  report: YaraScanReport | null,
  name: string | null,
): YaraMatchedRule | null {
  if (!report || !name) {
    return null;
  }
  return report.matches.find((item) => item.name === name) ?? null;
}

export function firstHit(rule: YaraMatchedRule | null): YaraStringHit | null {
  return rule?.strings[0] ?? null;
}

export function formatOffset(offset: number): string {
  return `0x${offset.toString(16).padStart(8, "0")}`;
}

export function hexPairs(hex: string): string[] {
  const clean = hex.replace(/[^0-9a-fA-F]/g, "");
  const pairs: string[] = [];
  for (let index = 0; index < clean.length; index += 2) {
    pairs.push(clean.slice(index, index + 2));
  }
  return pairs;
}

export function toggleName(selected: readonly string[], name: string): string[] {
  return selected.includes(name) ? selected.filter((item) => item !== name) : [...selected, name];
}

export function toggleIoc(selected: readonly YaraIoc[], ioc: YaraIoc): YaraIoc[] {
  const exists = selected.some((item) => item.kind === ioc.kind && item.value === ioc.value);
  if (exists) {
    return selected.filter((item) => !(item.kind === ioc.kind && item.value === ioc.value));
  }
  return [...selected, ioc];
}

export function iocKey(ioc: YaraIoc): string {
  return `${ioc.kind}:${ioc.value}`;
}

/** Pure helpers for the offline Binary Analysis studio. */

import type {
  BinaryAnalysisReport,
  BinaryFunction,
  BinaryString,
  CfgEdgeKind,
} from "../../api/types";

export type BinaryTab = "disassembly" | "sections" | "imports" | "strings" | "hex";

export type BinaryDisasmMode = "linear" | "cfg";

export const BINARY_TABS: ReadonlyArray<{ id: BinaryTab; label: string }> = [
  { id: "disassembly", label: "Disassembly & CFG" },
  { id: "sections", label: "Sections & Entropy" },
  { id: "imports", label: "Imports & Exports" },
  { id: "strings", label: "Strings & IOCs" },
  { id: "hex", label: "Hex View" },
];

export const PROMOTABLE_IOC_KINDS: ReadonlySet<string> = new Set(["url", "ip", "domain"]);

export function formatVa(value: number | null | undefined): string {
  if (value === null || value === undefined || !Number.isFinite(value)) {
    return "—";
  }
  return `0x${value.toString(16).padStart(8, "0")}`;
}

export function filterFunctions(functions: readonly BinaryFunction[], query: string): BinaryFunction[] {
  const needle = query.trim().toLowerCase();
  if (needle.length === 0) {
    return [...functions];
  }
  return functions.filter((item) => {
    const haystack = `${item.name} ${formatVa(item.start_va)} ${item.start_va}`.toLowerCase();
    return haystack.includes(needle);
  });
}

export function filterStrings(strings: readonly BinaryString[], query: string): BinaryString[] {
  const needle = query.trim().toLowerCase();
  if (needle.length === 0) {
    return [...strings];
  }
  return strings.filter((item) => {
    const haystack = `${item.value} ${item.ioc_kind ?? ""} ${item.encoding}`.toLowerCase();
    return haystack.includes(needle);
  });
}

export function mnemonicTone(mnemonic: string): string {
  const head = mnemonic.trim().toLowerCase();
  if (head.startsWith("call")) {
    return "text-[var(--accent-text)]";
  }
  if (head.startsWith("j") || head === "ret" || head === "retn") {
    return "text-[var(--warn)]";
  }
  if (head === "cmp" || head === "test") {
    return "text-[var(--ai)]";
  }
  return "text-[var(--text-primary)]";
}

export function edgeStroke(kind: string): string {
  if (kind === "conditional_true") {
    return "var(--ok)";
  }
  if (kind === "conditional_false") {
    return "var(--danger)";
  }
  if (kind === "unconditional" || kind === "fallthrough" || kind === "call") {
    return "var(--accent)";
  }
  return "var(--text-muted)";
}

export function isCfgEdgeKind(value: string): value is CfgEdgeKind {
  return (
    value === "fallthrough" ||
    value === "conditional_true" ||
    value === "conditional_false" ||
    value === "unconditional" ||
    value === "call"
  );
}

export type CfgNodeLayout = {
  id: string;
  x: number;
  y: number;
  width: number;
  height: number;
};

export function layoutCfgBlocks(functionItem: BinaryFunction | null): CfgNodeLayout[] {
  if (!functionItem) {
    return [];
  }
  const width = 220;
  const gap = 36;
  return functionItem.basic_blocks.map((block, index) => ({
    id: block.id,
    x: 24,
    y: 16 + index * (96 + gap),
    width,
    height: 96,
  }));
}

export function promotableStrings(strings: readonly BinaryString[]): BinaryString[] {
  return strings.filter((item) => item.ioc_kind !== null && PROMOTABLE_IOC_KINDS.has(item.ioc_kind));
}

export function stringSelectionKey(item: BinaryString): string {
  return `${item.offset}:${item.encoding}:${item.value}`;
}

export function mitigationLabels(report: BinaryAnalysisReport): string[] {
  const labels: string[] = [];
  if (report.mitigations.nx_dep) {
    labels.push("NX");
  }
  if (report.mitigations.pie_aslr) {
    labels.push("PIE");
  }
  if (report.mitigations.stack_canary) {
    labels.push("Canary");
  }
  if (report.mitigations.relro) {
    labels.push("RELRO");
  }
  if (report.mitigations.signed_or_cert_table) {
    labels.push("Signed");
  }
  return labels;
}

export function bytesToBase64(bytes: Uint8Array): string {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  let out = "";
  let index = 0;
  while (index + 3 <= bytes.length) {
    const b0 = bytes[index] ?? 0;
    const b1 = bytes[index + 1] ?? 0;
    const b2 = bytes[index + 2] ?? 0;
    const chunk = (b0 << 16) | (b1 << 8) | b2;
    out += alphabet[(chunk >> 18) & 63] ?? "";
    out += alphabet[(chunk >> 12) & 63] ?? "";
    out += alphabet[(chunk >> 6) & 63] ?? "";
    out += alphabet[chunk & 63] ?? "";
    index += 3;
  }
  const rest = bytes.length - index;
  if (rest === 1) {
    const chunk = (bytes[index] ?? 0) << 16;
    out += alphabet[(chunk >> 18) & 63] ?? "";
    out += alphabet[(chunk >> 12) & 63] ?? "";
    out += "==";
  } else if (rest === 2) {
    const chunk = ((bytes[index] ?? 0) << 16) | ((bytes[index + 1] ?? 0) << 8);
    out += alphabet[(chunk >> 18) & 63] ?? "";
    out += alphabet[(chunk >> 12) & 63] ?? "";
    out += alphabet[(chunk >> 6) & 63] ?? "";
    out += "=";
  }
  return out;
}

export function entropyBarWidth(entropy: number): number {
  if (!Number.isFinite(entropy)) {
    return 0;
  }
  return Math.max(0, Math.min(100, (entropy / 8) * 100));
}

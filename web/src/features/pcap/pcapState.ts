/** Pure helpers for the Packet Forensics 3-pane studio. */

import type { PcapIocs, PcapPacket } from "../../api/types";
import { PALETTE } from "../../styles/palette";

export type PcapStudioTab = "packets" | "flows" | "hierarchy" | "iocs";

export type PcapIocKind = "ips" | "domains" | "tls_snis" | "ja3_hashes" | "http_hosts";

export type PcapIocSelection = Record<PcapIocKind, string[]>;

export type HexDumpRow = {
  offset: string;
  hex: string;
  ascii: string;
};

export const PCAP_STUDIO_TABS: ReadonlyArray<{ id: PcapStudioTab; label: string }> = [
  { id: "packets", label: "Packets" },
  { id: "flows", label: "Flows & Beaconing" },
  { id: "hierarchy", label: "Protocol Hierarchy" },
  { id: "iocs", label: "IOCs & Promote" },
];

export const PCAP_IOC_KINDS: ReadonlyArray<{ id: PcapIocKind; label: string }> = [
  { id: "ips", label: "IPs" },
  { id: "domains", label: "Domains" },
  { id: "tls_snis", label: "TLS SNIs" },
  { id: "ja3_hashes", label: "JA3" },
  { id: "http_hosts", label: "HTTP Hosts" },
];

const PROTOCOL_TONES: Record<string, string> = {
  DNS: PALETTE.accentText,
  TLS: PALETTE.warning,
  HTTP: PALETTE.success,
  TCP: PALETTE.textMuted,
  UDP: PALETTE.ai,
  ICMP: PALETTE.danger,
  ICMPv6: PALETTE.danger,
  ARP: PALETTE.warning,
};

export function emptyIocSelection(): PcapIocSelection {
  return { ips: [], domains: [], tls_snis: [], ja3_hashes: [], http_hosts: [] };
}

export function protocolTone(protocol: string): string {
  return PROTOCOL_TONES[protocol] ?? "var(--text-muted)";
}

export function protocolRowBackground(protocol: string, selected: boolean): string {
  if (selected) {
    return "var(--accent-soft)";
  }
  const tone = PROTOCOL_TONES[protocol];
  if (!tone) {
    return "transparent";
  }
  return `${tone}22`;
}

export function validateDisplayFilterSyntax(expr: string): { valid: boolean; message: string } {
  const trimmed = expr.trim();
  if (trimmed.length === 0) {
    return { valid: true, message: "no filter" };
  }
  if (trimmed.length > 512) {
    return { valid: false, message: "filter exceeds 512 characters" };
  }
  if (/[;&|]$/.test(trimmed) || /&&\s*$/.test(trimmed) || /\|\|\s*$/.test(trimmed)) {
    return { valid: false, message: "filter ends with an operator" };
  }
  let quotes = 0;
  for (const char of trimmed) {
    if (char === '"') {
      quotes += 1;
    }
  }
  if (quotes % 2 !== 0) {
    return { valid: false, message: "unbalanced quotes" };
  }
  return { valid: true, message: "syntax ok" };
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

export function hexDumpRows(hex: string, ascii: string): HexDumpRow[] {
  const clean = hex.replace(/[^0-9a-fA-F]/g, "");
  const rows: HexDumpRow[] = [];
  for (let offset = 0; offset < clean.length; offset += 32) {
    const slice = clean.slice(offset, offset + 32);
    const pairs: string[] = [];
    for (let index = 0; index < slice.length; index += 2) {
      pairs.push(slice.slice(index, index + 2));
    }
    const asciiStart = offset / 2;
    const asciiSlice = ascii.slice(asciiStart, asciiStart + pairs.length);
    rows.push({
      offset: (offset / 2).toString(16).padStart(4, "0"),
      hex: pairs.join(" ").padEnd(47, " "),
      ascii: asciiSlice,
    });
  }
  return rows;
}

export function toggleIocValue(
  selection: PcapIocSelection,
  kind: PcapIocKind,
  value: string,
): PcapIocSelection {
  const current = selection[kind];
  const next = current.includes(value)
    ? current.filter((item) => item !== value)
    : [...current, value].sort((left, right) => left.localeCompare(right));
  return { ...selection, [kind]: next };
}

export function selectAllIocs(iocs: PcapIocs): PcapIocSelection {
  return {
    ips: [...iocs.ips],
    domains: [...iocs.domains],
    tls_snis: [...iocs.tls_snis],
    ja3_hashes: [...iocs.ja3_hashes],
    http_hosts: [...iocs.http_hosts],
  };
}

export function selectedIocCount(selection: PcapIocSelection): number {
  return (
    selection.ips.length +
    selection.domains.length +
    selection.tls_snis.length +
    selection.ja3_hashes.length +
    selection.http_hosts.length
  );
}

export function findPacket(packets: readonly PcapPacket[], number: number | null): PcapPacket | null {
  if (number === null) {
    return packets[0] ?? null;
  }
  return packets.find((packet) => packet.number === number) ?? packets[0] ?? null;
}

export function beaconingLabel(score: number): string {
  if (score >= 0.8) {
    return "regular";
  }
  if (score >= 0.4) {
    return "possible";
  }
  return "irregular";
}

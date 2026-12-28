import { describe, expect, it } from "vitest";
import type { PcapIocs } from "../../api/types";
import {
  beaconingLabel,
  bytesToBase64,
  emptyIocSelection,
  findPacket,
  hexDumpRows,
  protocolTone,
  selectAllIocs,
  selectedIocCount,
  toggleIocValue,
  validateDisplayFilterSyntax,
} from "./pcapState";

describe("pcapState", () => {
  it("accepts empty filters and rejects trailing operators", () => {
    expect(validateDisplayFilterSyntax("").valid).toBe(true);
    expect(validateDisplayFilterSyntax('dns || tls.sni contains "example"').valid).toBe(true);
    expect(validateDisplayFilterSyntax("dns &&").valid).toBe(false);
    expect(validateDisplayFilterSyntax('tls.sni contains "corp').valid).toBe(false);
  });

  it("builds 16-byte hex dump rows from compact hex", () => {
    const rows = hexDumpRows("00112233445566778899aabbccddeeff00", ".................");
    expect(rows).toHaveLength(2);
    expect(rows[0]?.offset).toBe("0000");
    expect(rows[0]?.hex.startsWith("00 11 22")).toBe(true);
    expect(rows[1]?.offset).toBe("0010");
  });

  it("toggles IOC selection and counts selected indicators", () => {
    const iocs: PcapIocs = {
      ips: ["192.0.2.10"],
      domains: ["beacon.example.com"],
      tls_snis: ["example.com"],
      ja3_hashes: ["abc"],
      http_hosts: ["example.com"],
      user_agents: ["BastionSample/1.0"],
    };
    const selected = toggleIocValue(emptyIocSelection(), "ips", "192.0.2.10");
    expect(selected.ips).toEqual(["192.0.2.10"]);
    expect(selectedIocCount(selectAllIocs(iocs))).toBe(5);
    expect(toggleIocValue(selected, "ips", "192.0.2.10").ips).toEqual([]);
  });

  it("encodes bytes, colors protocols, and finds packets", () => {
    expect(bytesToBase64(new Uint8Array([0x0a, 0x0b]))).toBe(btoa("\n\u000b"));
    expect(protocolTone("DNS")).toBe("#4e80bd");
    expect(beaconingLabel(0.9)).toBe("regular");
    const packets = [
      {
        number: 1,
        timestamp_ms: 0,
        time_label: "0.000000",
        src: "192.0.2.10",
        dst: "192.0.2.53",
        protocol: "DNS",
        length: 64,
        captured_length: 64,
        info: "query",
        layers: [],
        hex: "00",
        ascii: ".",
        l7_protocols: ["dns"],
      },
    ];
    expect(findPacket(packets, 1)?.protocol).toBe("DNS");
  });
});

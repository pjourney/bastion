import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import type { ApiClient } from "../../api/client";
import type { PcapAnalysisReport } from "../../api/types";
import { PcapStudio } from "./PcapStudio";

function reportFixture(): PcapAnalysisReport {
  return {
    filename: "bastion-sample.pcap",
    format: "pcap",
    sha256: "a".repeat(64),
    byte_length: 1024,
    packet_count: 2,
    parsed_packets: 2,
    returned_packets: 2,
    truncated: false,
    warnings: [],
    filter: null,
    filter_valid: true,
    packets: [
      {
        number: 1,
        timestamp_ms: 0,
        time_label: "0.000000",
        src: "192.0.2.10",
        dst: "192.0.2.53",
        protocol: "DNS",
        length: 74,
        captured_length: 74,
        info: "Standard query A beacon.example.com",
        layers: [
          { name: "Ethernet II", fields: [{ name: "Type", value: "IPv4" }] },
          { name: "DNS", fields: [{ name: "QNAME", value: "beacon.example.com" }] },
        ],
        hex: "00112233445566778899aabbccddeeff",
        ascii: "................",
        l7_protocols: ["dns"],
        dns_qname: "beacon.example.com",
      },
      {
        number: 2,
        timestamp_ms: 10,
        time_label: "0.010000",
        src: "192.0.2.10",
        dst: "203.0.113.50",
        protocol: "TLS",
        length: 120,
        captured_length: 120,
        info: "Client Hello SNI=example.com",
        layers: [{ name: "TLS", fields: [{ name: "SNI", value: "example.com" }] }],
        hex: "160301",
        ascii: "...",
        l7_protocols: ["tls"],
        tls_sni: "example.com",
      },
    ],
    flows: [
      {
        src_ip: "192.0.2.10",
        src_port: 53000,
        dst_ip: "203.0.113.50",
        dst_port: 443,
        protocol: "TCP",
        packets: 6,
        bytes: 720,
        first_seen_ms: 0,
        last_seen_ms: 5000,
        duration_ms: 5000,
        l7_protocols: ["tls"],
        beaconing_score: 0.92,
      },
    ],
    protocol_hierarchy: [{ protocol: "DNS", packets: 1, bytes: 74, pct: 50 }],
    iocs: {
      ips: ["192.0.2.10"],
      domains: ["beacon.example.com"],
      tls_snis: ["example.com"],
      ja3_hashes: ["0123456789abcdef0123456789abcdef"],
      http_hosts: ["example.com"],
      user_agents: ["BastionSample/1.0"],
    },
    passive_only: true,
    live_capture: false,
  };
}

describe("PcapStudio", () => {
  it("loads the sample capture into the 3-pane layout and promotes selected IOCs", async () => {
    const user = userEvent.setup();
    const getPcapSample = vi.fn(async () => reportFixture());
    const analyzePcap = vi.fn(async () => reportFixture());
    const promotePcapIocs = vi.fn(async () => ({
      created_entities: 2,
      source_id: "src-1",
      provenance: "external",
      sha256: "a".repeat(64),
      filename: "bastion-sample.pcap",
      marking: "tlp:amber",
      audit_entry_id: "aud-1",
      audit_hash: "b".repeat(64),
      iocs: reportFixture().iocs,
    }));
    const client = { getPcapSample, analyzePcap, promotePcapIocs } as unknown as ApiClient;
    render(<PcapStudio client={client} caseId="case-1" caseMarking="tlp:amber" />);
    await waitFor(() => expect(getPcapSample).toHaveBeenCalled());
    expect(await screen.findByTestId("pcap-packet-list")).toBeInTheDocument();
    expect(screen.getByTestId("pcap-protocol-tree")).toHaveTextContent("QNAME");
    expect(screen.getByTestId("pcap-hex-viewer")).toHaveTextContent("0000");
    expect(screen.getAllByTestId("pcap-packet-row")).toHaveLength(2);
    await user.click(screen.getByTestId("pcap-tab-iocs"));
    await user.click(screen.getByLabelText("192.0.2.10"));
    await user.click(screen.getByTestId("pcap-promote"));
    await waitFor(() => expect(promotePcapIocs).toHaveBeenCalled());
    expect(await screen.findByTestId("pcap-promote-message")).toHaveTextContent("EXT provenance");
  });
});

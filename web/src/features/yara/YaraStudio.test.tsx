import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import type { ApiClient } from "../../api/client";
import type { YaraBuiltinPack, YaraScanReport } from "../../api/types";
import { YaraStudio } from "./YaraStudio";

function packFixture(): YaraBuiltinPack {
  return {
    rules_source: "rule pe_mz_header { condition: true }",
    rule_count: 1,
    rules: [
      {
        name: "pe_mz_header",
        tags: ["high", "executable"],
        severity: "high",
        meta: { description: "DOS MZ header", severity: "high" },
        string_ids: ["$mz"],
      },
    ],
    sample_filename: "bastion-yara-sample.bin",
    sample_sha256: "a".repeat(64),
    sample_byte_length: 128,
    passive_only: true,
    external_yara_binary: false,
  };
}

function reportFixture(): YaraScanReport {
  return {
    filename: "bastion-yara-sample.bin",
    sha256: "b".repeat(64),
    byte_length: 128,
    rule_count: 1,
    matched_rule_count: 1,
    matches: [
      {
        name: "pe_mz_header",
        tags: ["high", "executable"],
        severity: "high",
        meta: { description: "DOS MZ header", severity: "high" },
        strings: [
          {
            identifier: "$mz",
            offset: 0,
            length: 2,
            hex: "4d5a9000",
            ascii: "MZ..",
          },
        ],
      },
    ],
    iocs: [{ kind: "url", value: "http://c2.example.test/beacon", source_rule: "" }],
    warnings: [],
    truncated: false,
    passive_only: true,
    live_scan: false,
  };
}

describe("YaraStudio", () => {
  it("scans the built-in sample, shows offset context, and promotes EXT", async () => {
    const user = userEvent.setup();
    const getYaraBuiltinRules = vi.fn(async () => packFixture());
    const scanYara = vi.fn(async () => reportFixture());
    const promoteYaraIocs = vi.fn(async () => ({
      created_entities: 2,
      source_id: "src-1",
      provenance: "external",
      sha256: "b".repeat(64),
      filename: "bastion-yara-sample.bin",
      marking: "tlp:amber",
      audit_entry_id: "aud-1",
      audit_hash: "c".repeat(64),
      signatures: ["pe_mz_header"],
      iocs: reportFixture().iocs,
    }));
    const client = { getYaraBuiltinRules, scanYara, promoteYaraIocs } as unknown as ApiClient;
    render(<YaraStudio client={client} caseId="case-1" caseMarking="tlp:amber" />);
    await waitFor(() => expect(getYaraBuiltinRules).toHaveBeenCalled());
    await user.click(screen.getByTestId("yara-scan-sample"));
    expect(await screen.findByTestId("yara-match-table")).toHaveTextContent("pe_mz_header");
    expect(screen.getByTestId("yara-hex-viewer")).toHaveTextContent("4d");
    expect(screen.getByTestId("yara-ascii-viewer")).toHaveTextContent("MZ");
    const matchRow = screen.getByTestId("yara-match-row");
    const matchCheckbox = matchRow.querySelector("input[type='checkbox']");
    expect(matchCheckbox).not.toBeNull();
    if (matchCheckbox) {
      await user.click(matchCheckbox);
    }
    await user.click(screen.getByTestId("yara-promote"));
    await waitFor(() => expect(promoteYaraIocs).toHaveBeenCalled());
    expect(await screen.findByTestId("yara-promote-message")).toHaveTextContent("EXT provenance");
  });
});

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { ApiClient } from "../../api/client";
import type {
  Marking,
  YaraBuiltinPack,
  YaraIoc,
  YaraMatchedRule,
  YaraScanReport,
  YaraStringHit,
} from "../../api/types";
import { MarkingPill } from "../../components/MarkingPill";
import {
  bytesToBase64,
  findMatchedRule,
  firstHit,
  formatOffset,
  hexPairs,
  iocKey,
  severityTone,
  toggleIoc,
  toggleName,
} from "./yaraState";

type Props = {
  client: ApiClient;
  caseId: string;
  caseMarking?: Marking;
};

const CONTROL = "rounded-[3px] border px-2 py-1 text-[12px]";

export function YaraStudio({ client, caseId, caseMarking = "tlp:clear" }: Props) {
  const [pack, setPack] = useState<YaraBuiltinPack | null>(null);
  const [enabledRules, setEnabledRules] = useState<string[]>([]);
  const [customRules, setCustomRules] = useState("");
  const [report, setReport] = useState<YaraScanReport | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [selectedRule, setSelectedRule] = useState<string | null>(null);
  const [selectedHit, setSelectedHit] = useState<YaraStringHit | null>(null);
  const [selectedSignatures, setSelectedSignatures] = useState<string[]>([]);
  const [selectedIocs, setSelectedIocs] = useState<YaraIoc[]>([]);
  const [promoteMessage, setPromoteMessage] = useState<string | null>(null);
  const [payloadBase64, setPayloadBase64] = useState<string | null>(null);
  const [filename, setFilename] = useState("bastion-yara-sample.bin");
  const [useSample, setUseSample] = useState(true);
  const loadGeneration = useRef(0);
  const fileInput = useRef<HTMLInputElement>(null);

  const visibleMatches = useMemo(() => {
    if (!report) {
      return [];
    }
    if (enabledRules.length === 0) {
      return report.matches;
    }
    return report.matches.filter((item) => enabledRules.includes(item.name));
  }, [enabledRules, report]);

  const activeRule = findMatchedRule(report, selectedRule);

  const applyReport = useCallback((next: YaraScanReport) => {
    setReport(next);
    const first = next.matches[0] ?? null;
    setSelectedRule(first?.name ?? null);
    setSelectedHit(firstHit(first));
    setSelectedSignatures([]);
    setSelectedIocs([]);
    setPromoteMessage(null);
  }, []);

  const loadPack = useCallback(async () => {
    try {
      const next = await client.getYaraBuiltinRules();
      setPack(next);
      setEnabledRules(next.rules.map((rule) => rule.name));
      setCustomRules("");
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "built-in pack failed");
    }
  }, [client]);

  useEffect(() => {
    void loadPack();
  }, [loadPack]);

  const scan = useCallback(
    async (sample: boolean) => {
      const generation = loadGeneration.current + 1;
      loadGeneration.current = generation;
      setBusy(true);
      setError(null);
      try {
        const next = await client.scanYara(caseId, {
          filename: sample ? pack?.sample_filename ?? "bastion-yara-sample.bin" : filename,
          payload_base64: sample ? undefined : payloadBase64 ?? undefined,
          use_sample: sample,
          rules: customRules.trim() || undefined,
          include_builtin: true,
        });
        if (loadGeneration.current !== generation) {
          return;
        }
        setUseSample(sample);
        if (sample) {
          setPayloadBase64(null);
          setFilename(next.filename);
        }
        applyReport(next);
      } catch (caught) {
        if (loadGeneration.current !== generation) {
          return;
        }
        setError(caught instanceof Error ? caught.message : "yara scan failed");
      } finally {
        if (loadGeneration.current === generation) {
          setBusy(false);
        }
      }
    },
    [applyReport, caseId, client, customRules, filename, pack?.sample_filename, payloadBase64],
  );

  const onUpload = useCallback(
    async (file: File) => {
      const buffer = new Uint8Array(await file.arrayBuffer());
      setPayloadBase64(bytesToBase64(buffer));
      setFilename(file.name);
      setUseSample(false);
      const generation = loadGeneration.current + 1;
      loadGeneration.current = generation;
      setBusy(true);
      setError(null);
      try {
        const next = await client.scanYara(caseId, {
          filename: file.name,
          payload_base64: bytesToBase64(buffer),
          use_sample: false,
          rules: customRules.trim() || undefined,
          include_builtin: true,
        });
        if (loadGeneration.current !== generation) {
          return;
        }
        applyReport(next);
      } catch (caught) {
        if (loadGeneration.current !== generation) {
          return;
        }
        setError(caught instanceof Error ? caught.message : "yara upload failed");
      } finally {
        if (loadGeneration.current === generation) {
          setBusy(false);
        }
      }
    },
    [applyReport, caseId, client, customRules],
  );

  const promote = useCallback(async () => {
    if (!report) {
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const result = await client.promoteYaraIocs(caseId, {
        confirm: true,
        filename,
        payload_base64: payloadBase64 ?? undefined,
        use_sample: useSample,
        rules: customRules.trim() || undefined,
        include_builtin: true,
        signatures: selectedSignatures,
        iocs: selectedIocs,
      });
      setPromoteMessage(
        `Promoted ${result.created_entities} entit(y/ies) with EXT provenance · audit ${result.audit_hash.slice(0, 12)}`,
      );
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "yara promote failed");
    } finally {
      setBusy(false);
    }
  }, [
    caseId,
    client,
    customRules,
    filename,
    payloadBase64,
    report,
    selectedIocs,
    selectedSignatures,
    useSample,
  ]);

  return (
    <section
      className="flex h-full min-h-0 flex-col"
      data-testid="yara-studio"
      style={{ background: "var(--bg-0)", color: "var(--text)" }}
    >
      <header
        className="flex flex-wrap items-center gap-2 border-b px-3 py-2"
        style={{ borderColor: "var(--border)", background: "var(--bg-1)" }}
      >
        <div className="mr-2">
          <div className="text-[13px] font-semibold">YARA Signatures</div>
          <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>
            Offline byte/string matching · passive only
          </div>
        </div>
        <MarkingPill marking={caseMarking} />
        <button
          type="button"
          data-testid="yara-scan-sample"
          className={CONTROL}
          style={{ borderColor: "var(--border-strong)", background: "var(--bg-2)" }}
          onClick={() => void scan(true)}
          disabled={busy}
        >
          Scan Built-in Sample
        </button>
        <label
          className={`${CONTROL} cursor-pointer`}
          style={{ borderColor: "var(--border-strong)", background: "var(--bg-2)" }}
          onDragOver={(event) => event.preventDefault()}
          onDrop={(event) => {
            event.preventDefault();
            const file = event.dataTransfer.files[0];
            if (file) {
              void onUpload(file);
            }
          }}
        >
          Upload Artifact
          <input
            ref={fileInput}
            data-testid="yara-upload"
            type="file"
            className="hidden"
            onChange={(event) => {
              const file = event.target.files?.[0];
              if (file) {
                void onUpload(file);
              }
            }}
           aria-label="Yara upload" />
        </label>
        <span className="text-[11px]" style={{ color: "var(--text-muted)" }} data-testid="yara-filename">
          {filename}
        </span>
        {busy ? (
          <span className="text-[11px]" style={{ color: "var(--accent-text)" }}>
            Scanning…
          </span>
        ) : null}
      </header>
      {error ? (
        <div className="px-3 py-2 text-[12px]" style={{ color: "var(--danger)" }} data-testid="yara-error">
          {error}
        </div>
      ) : null}
      <div className="grid min-h-0 flex-1 grid-cols-[280px_minmax(0,1fr)_320px]">
        <aside
          className="min-h-0 overflow-auto border-r px-3 py-2"
          style={{ borderColor: "var(--border)", background: "var(--bg-1)" }}
          data-testid="yara-rule-pane"
        >
          <div className="mb-2 text-[11px] font-semibold uppercase tracking-wide" style={{ color: "var(--text-faint)" }}>
            Built-in pack
          </div>
          <div className="mb-3 flex flex-col gap-1">
            {(pack?.rules ?? []).map((rule) => {
              const tone = severityTone(rule.severity);
              const enabled = enabledRules.includes(rule.name);
              return (
                <label
                  key={rule.name}
                  className="flex items-center gap-2 rounded-[3px] px-1 py-0.5 text-[12px]"
                  style={{ background: enabled ? "var(--bg-2)" : "transparent" }}
                >
                  <input
                    type="checkbox"
                    checked={enabled}
                    onChange={() => setEnabledRules((current) => toggleName(current, rule.name))}
                  />
                  <span className="min-w-0 flex-1 truncate">{rule.name}</span>
                  <span
                    className="rounded-[2px] px-1 text-[10px]"
                    style={{ color: tone.fg, background: tone.bg, border: `1px solid ${tone.border}` }}
                  >
                    {rule.severity}
                  </span>
                </label>
              );
            })}
          </div>
          <div className="mb-1 text-[11px] font-semibold uppercase tracking-wide" style={{ color: "var(--text-faint)" }}>
            Custom rules
          </div>
          <textarea
            data-testid="yara-rule-editor"
            className="field min-h-[180px] font-mono"
            value={customRules}
            onChange={(event) => setCustomRules(event.target.value)}
            placeholder={'rule custom_marker {\n  strings:\n    $a = "marker"\n  condition:\n    $a\n}'}
           aria-label="Yara rule editor" />
        </aside>
        <div className="flex min-h-0 flex-col">
          <div
            className="min-h-0 flex-1 overflow-auto"
            data-testid="yara-match-table"
          >
            <table className="w-full text-left text-[12px]">
              <thead style={{ background: "var(--bg-1)", color: "var(--text-muted)" }}>
                <tr>
                  <th className="px-2 py-1 font-medium"> </th>
                  <th className="px-2 py-1 font-medium">Rule</th>
                  <th className="px-2 py-1 font-medium">Severity</th>
                  <th className="px-2 py-1 font-medium">Tags</th>
                  <th className="px-2 py-1 font-medium">Hits</th>
                  <th className="px-2 py-1 font-medium">Offset</th>
                </tr>
              </thead>
              <tbody>
                {visibleMatches.map((matched) => {
                  const tone = severityTone(matched.severity);
                  const selected = selectedRule === matched.name;
                  return (
                    <tr
                      key={matched.name}
                      data-testid="yara-match-row"
                      className="cursor-pointer border-t"
                      style={{
                        borderColor: "var(--border)",
                        background: selected ? "var(--accent-selection)" : "transparent",
                      }}
                      onClick={() => {
                        setSelectedRule(matched.name);
                        setSelectedHit(firstHit(matched));
                      }}
                    >
                      <td className="px-2 py-1">
                        <input
                          type="checkbox"
                          checked={selectedSignatures.includes(matched.name)}
                          onChange={(event) => {
                            event.stopPropagation();
                            setSelectedSignatures((current) => toggleName(current, matched.name));
                          }}
                          onClick={(event) => event.stopPropagation()}
                          aria-label={`Select signature ${matched.name}`}
                        />
                      </td>
                      <td className="px-2 py-1 font-medium">{matched.name}</td>
                      <td className="px-2 py-1">
                        <span
                          className="rounded-[2px] px-1 text-[10px]"
                          style={{ color: tone.fg, background: tone.bg, border: `1px solid ${tone.border}` }}
                        >
                          {matched.severity}
                        </span>
                      </td>
                      <td className="px-2 py-1" style={{ color: "var(--text-muted)" }}>
                        {matched.tags.join(", ")}
                      </td>
                      <td className="px-2 py-1">{matched.strings.length}</td>
                      <td className="px-2 py-1 font-mono">
                        {matched.strings[0] ? formatOffset(matched.strings[0].offset) : "—"}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
            {report && visibleMatches.length === 0 ? (
              <div className="px-3 py-4 text-[12px]" style={{ color: "var(--text-muted)" }}>
                No rules matched this artifact.
              </div>
            ) : null}
          </div>
          <div
            className="flex flex-wrap items-center gap-2 border-t px-3 py-2"
            style={{ borderColor: "var(--border)", background: "var(--bg-1)" }}
          >
            <button
              type="button"
              data-testid="yara-promote"
              className={CONTROL}
              style={{
                borderColor: "var(--accent)",
                background: "var(--accent-soft)",
                color: "var(--text)",
              }}
              disabled={busy || (selectedSignatures.length === 0 && selectedIocs.length === 0)}
              onClick={() => void promote()}
            >
              Promote Selected to Case (EXT)
            </button>
            {promoteMessage ? (
              <span className="text-[12px]" data-testid="yara-promote-message" style={{ color: "var(--ext)" }}>
                {promoteMessage}
              </span>
            ) : (
              <span className="text-[11px]" style={{ color: "var(--text-muted)" }}>
                Human confirm required · never silent writeback
              </span>
            )}
          </div>
        </div>
        <aside
          className="min-h-0 overflow-auto border-l px-3 py-2"
          style={{ borderColor: "var(--border)", background: "var(--bg-1)" }}
          data-testid="yara-context-pane"
        >
          <div className="mb-2 text-[11px] font-semibold uppercase tracking-wide" style={{ color: "var(--text-faint)" }}>
            Match context
          </div>
          {activeRule ? (
            <RuleContext
              rule={activeRule}
              selectedHit={selectedHit}
              onSelectHit={setSelectedHit}
            />
          ) : (
            <div className="text-[12px]" style={{ color: "var(--text-muted)" }}>
              Scan the built-in sample or upload an artifact to inspect offsets.
            </div>
          )}
          <div className="mt-4 mb-2 text-[11px] font-semibold uppercase tracking-wide" style={{ color: "var(--text-faint)" }}>
            Extracted IOCs
          </div>
          <div className="flex flex-col gap-1" data-testid="yara-ioc-list">
            {(report?.iocs ?? []).map((ioc) => (
              <label key={iocKey(ioc)} className="flex items-center gap-2 text-[12px]">
                <input
                  type="checkbox"
                  checked={selectedIocs.some((item) => item.kind === ioc.kind && item.value === ioc.value)}
                  onChange={() => setSelectedIocs((current) => toggleIoc(current, ioc))}
                />
                <span className="font-mono" style={{ color: "var(--text-muted)" }}>
                  {ioc.kind}
                </span>
                <span className="truncate">{ioc.value}</span>
              </label>
            ))}
          </div>
        </aside>
      </div>
    </section>
  );
}

function RuleContext({
  rule,
  selectedHit,
  onSelectHit,
}: {
  rule: YaraMatchedRule;
  selectedHit: YaraStringHit | null;
  onSelectHit: (hit: YaraStringHit) => void;
}) {
  const hit = selectedHit ?? firstHit(rule);
  return (
    <div>
      <div className="mb-1 text-[13px] font-semibold">{rule.name}</div>
      <div className="mb-2 text-[11px]" style={{ color: "var(--text-muted)" }}>
        {rule.meta.description ?? rule.tags.join(", ")}
      </div>
      <div className="mb-2 flex flex-col gap-1">
        {rule.strings.map((item) => (
          <button
            key={`${item.identifier}-${item.offset}`}
            type="button"
            className="rounded-[3px] px-2 py-1 text-left font-mono text-[11px]"
            style={{
              background:
                hit && hit.identifier === item.identifier && hit.offset === item.offset
                  ? "var(--accent-selection)"
                  : "var(--bg-2)",
              border: "1px solid var(--border)",
            }}
            onClick={() => onSelectHit(item)}
          >
            {item.identifier} @ {formatOffset(item.offset)} · {item.length} bytes
          </button>
        ))}
      </div>
      {hit ? (
        <div data-testid="yara-hex-viewer" className="rounded-[3px] p-2 font-mono text-[11px]" style={{ background: "var(--bg-inset)" }}>
          <div className="mb-1" style={{ color: "var(--text-muted)" }}>
            {formatOffset(hit.offset)}
          </div>
          <div className="mb-1 break-all">
            {hexPairs(hit.hex).map((pair, index) => (
              <span
                key={`${pair}-${index}`}
                className="mr-1 inline-block rounded-[2px] px-0.5"
                style={{ background: "var(--accent-soft)", color: "var(--text)" }}
              >
                {pair}
              </span>
            ))}
          </div>
          <div data-testid="yara-ascii-viewer" style={{ color: "var(--text-muted)" }}>
            {hit.ascii}
          </div>
        </div>
      ) : null}
    </div>
  );
}

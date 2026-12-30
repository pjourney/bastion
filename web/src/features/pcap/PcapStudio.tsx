import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { ApiClient } from "../../api/client";
import type { Marking, PcapAnalysisReport, PcapPacket } from "../../api/types";
import { MarkingPill } from "../../components/MarkingPill";
import {
  PCAP_IOC_KINDS,
  PCAP_STUDIO_TABS,
  beaconingLabel,
  bytesToBase64,
  emptyIocSelection,
  findPacket,
  hexDumpRows,
  protocolRowBackground,
  protocolTone,
  selectAllIocs,
  selectedIocCount,
  toggleIocValue,
  validateDisplayFilterSyntax,
  type PcapIocKind,
  type PcapIocSelection,
  type PcapStudioTab,
} from "./pcapState";

type Props = {
  client: ApiClient;
  caseId: string;
  caseMarking?: Marking;
};

const CONTROL = "rounded-[3px] border px-2 py-1 text-[12px]";

export function PcapStudio({ client, caseId, caseMarking = "tlp:clear" }: Props) {
  const [tab, setTab] = useState<PcapStudioTab>("packets");
  const [filter, setFilter] = useState("");
  const [report, setReport] = useState<PcapAnalysisReport | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [selectedNumber, setSelectedNumber] = useState<number | null>(null);
  const [collapsed, setCollapsed] = useState<Record<string, boolean>>({});
  const [selection, setSelection] = useState<PcapIocSelection>(emptyIocSelection);
  const [promoteMessage, setPromoteMessage] = useState<string | null>(null);
  const [payloadBase64, setPayloadBase64] = useState<string | null>(null);
  const [filename, setFilename] = useState("bastion-sample.pcap");
  const [useSample, setUseSample] = useState(true);
  const loadGeneration = useRef(0);
  const fileInput = useRef<HTMLInputElement>(null);
  const filterState = validateDisplayFilterSyntax(filter);

  const applyReport = useCallback((next: PcapAnalysisReport) => {
    setReport(next);
    setSelectedNumber(next.packets[0]?.number ?? null);
    setSelection(emptyIocSelection());
    setPromoteMessage(null);
    setCollapsed({});
  }, []);

  const loadSample = useCallback(async () => {
    const generation = loadGeneration.current + 1;
    loadGeneration.current = generation;
    setBusy(true);
    setError(null);
    try {
      const next = await client.getPcapSample(caseId);
      if (loadGeneration.current !== generation) {
        return;
      }
      setUseSample(true);
      setPayloadBase64(null);
      setFilename(next.filename);
      applyReport(next);
    } catch (caught) {
      if (loadGeneration.current !== generation) {
        return;
      }
      setError(caught instanceof Error ? caught.message : "sample capture failed");
    } finally {
      if (loadGeneration.current === generation) {
        setBusy(false);
      }
    }
  }, [applyReport, caseId, client]);

  const analyze = useCallback(
    async (nextFilter: string) => {
      const generation = loadGeneration.current + 1;
      loadGeneration.current = generation;
      setBusy(true);
      setError(null);
      try {
        const next = await client.analyzePcap(caseId, {
          filename,
          payload_base64: payloadBase64 ?? undefined,
          use_sample: useSample,
          filter: nextFilter.trim() || undefined,
        });
        if (loadGeneration.current !== generation) {
          return;
        }
        applyReport(next);
      } catch (caught) {
        if (loadGeneration.current !== generation) {
          return;
        }
        setError(caught instanceof Error ? caught.message : "pcap analyze failed");
      } finally {
        if (loadGeneration.current === generation) {
          setBusy(false);
        }
      }
    },
    [applyReport, caseId, client, filename, payloadBase64, useSample],
  );

  useEffect(() => {
    void loadSample();
  }, [loadSample]);

  const selected = useMemo(
    () => findPacket(report?.packets ?? [], selectedNumber),
    [report, selectedNumber],
  );

  const onUpload = useCallback(
    async (file: File) => {
      const buffer = await file.arrayBuffer();
      const encoded = bytesToBase64(new Uint8Array(buffer));
      setUseSample(false);
      setPayloadBase64(encoded);
      setFilename(file.name);
      const generation = loadGeneration.current + 1;
      loadGeneration.current = generation;
      setBusy(true);
      setError(null);
      try {
        const next = await client.analyzePcap(caseId, {
          filename: file.name,
          payload_base64: encoded,
          filter: filter.trim() || undefined,
        });
        if (loadGeneration.current !== generation) {
          return;
        }
        applyReport(next);
      } catch (caught) {
        if (loadGeneration.current !== generation) {
          return;
        }
        setError(caught instanceof Error ? caught.message : "pcap upload failed");
      } finally {
        if (loadGeneration.current === generation) {
          setBusy(false);
        }
      }
    },
    [applyReport, caseId, client, filter],
  );

  const promote = useCallback(async () => {
    if (!report || selectedIocCount(selection) === 0) {
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const result = await client.promotePcapIocs(caseId, {
        confirm: true,
        filename,
        payload_base64: payloadBase64 ?? undefined,
        use_sample: useSample,
        tlp: caseMarking,
        ips: selection.ips,
        domains: selection.domains,
        tls_snis: selection.tls_snis,
        ja3_hashes: selection.ja3_hashes,
        http_hosts: selection.http_hosts,
      });
      setPromoteMessage(
        `Promoted ${result.created_entities} entit${result.created_entities === 1 ? "y" : "ies"} with EXT provenance (audit ${result.audit_hash.slice(0, 12)})`,
      );
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "pcap promote failed");
    } finally {
      setBusy(false);
    }
  }, [caseId, caseMarking, client, filename, payloadBase64, report, selection, useSample]);

  return (
    <section
      className="flex h-full min-h-0 flex-col"
      data-testid="pcap-studio"
      style={{ background: "var(--bg-0)", color: "var(--text)" }}
    >
      <header
        className="flex flex-wrap items-center gap-2 border-b px-3 py-2"
        style={{ borderColor: "var(--border)", background: "var(--bg-1)" }}
      >
        <div className="mr-2">
          <div className="text-[13px] font-semibold">Packet Forensics</div>
          <div className="text-[11px]" style={{ color: "var(--text-muted)" }}>
            Offline PCAP / PCAPNG · passive only
          </div>
        </div>
        <MarkingPill marking={caseMarking} />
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
          Upload .pcap / .pcapng
          <input
            ref={fileInput}
            data-testid="pcap-upload"
            type="file"
            accept=".pcap,.pcapng,application/vnd.tcpdump.pcap"
            className="hidden"
            onChange={(event) => {
              const file = event.target.files?.[0];
              if (file) {
                void onUpload(file);
              }
            }}
           aria-label="Pcap upload" />
        </label>
        <button
          type="button"
          data-testid="pcap-load-sample"
          className={CONTROL}
          style={{ borderColor: "var(--border-strong)", background: "var(--bg-2)" }}
          onClick={() => void loadSample()}
        >
          Load Sample Capture
        </button>
        <input
          data-testid="pcap-filter"
          className={`${CONTROL} min-w-[280px] flex-1 font-mono`}
          style={{ borderColor: "var(--border-strong)", background: "var(--bg-2)", color: "var(--text)" }}
          placeholder='dns || tls.sni contains "example"'
          value={filter}
          onChange={(event) => setFilter(event.target.value)}
          onKeyDown={(event) => {
            if (event.key === "Enter" && filterState.valid) {
              void analyze(filter);
            }
          }}
         aria-label="Pcap filter" />
        <span
          data-testid="pcap-filter-badge"
          className="rounded-[3px] px-2 py-1 text-[11px]"
          style={{
            background: filterState.valid ? "rgba(61,153,112,0.12)" : "rgba(201,84,84,0.12)",
            color: filterState.valid ? "var(--ok)" : "var(--danger)",
          }}
        >
          {filterState.message}
        </span>
        <button
          type="button"
          data-testid="pcap-apply-filter"
          className={CONTROL}
          style={{ borderColor: "var(--border-strong)", background: "var(--bg-2)" }}
          disabled={!filterState.valid || busy}
          onClick={() => void analyze(filter)}
        >
          Apply Filter
        </button>
        {PCAP_STUDIO_TABS.map((item) => (
          <button
            key={item.id}
            type="button"
            data-testid={`pcap-tab-${item.id}`}
            className={CONTROL}
            style={{
              borderColor: tab === item.id ? "var(--accent)" : "var(--border)",
              background: tab === item.id ? "var(--accent-soft)" : "var(--bg-2)",
            }}
            onClick={() => setTab(item.id)}
          >
            {item.label}
          </button>
        ))}
      </header>
      {error ? (
        <div className="px-3 py-2 text-[12px]" style={{ color: "var(--danger)" }} data-testid="pcap-error">
          {error}
        </div>
      ) : null}
      {report ? (
        <div className="flex items-center gap-3 px-3 py-1 text-[11px]" style={{ color: "var(--text-muted)" }}>
          <span data-testid="pcap-filename">{report.filename}</span>
          <span>{report.format}</span>
          <span>{report.packet_count} packets</span>
          <span className="font-mono">{report.sha256.slice(0, 16)}</span>
          {report.truncated ? <span>truncated</span> : null}
          {busy ? <span>working…</span> : null}
        </div>
      ) : null}
      {tab === "packets" ? (
        <div className="grid min-h-0 flex-1 grid-rows-[minmax(180px,1.1fr)_minmax(160px,0.9fr)_minmax(140px,0.8fr)]">
          <PacketList
            packets={report?.packets ?? []}
            selectedNumber={selected?.number ?? null}
            onSelect={setSelectedNumber}
          />
          <ProtocolTree
            packet={selected}
            collapsed={collapsed}
            onToggle={(name) =>
              setCollapsed((current) => ({ ...current, [name]: !current[name] }))
            }
          />
          <HexViewer packet={selected} />
        </div>
      ) : null}
      {tab === "flows" ? <FlowsTable report={report} /> : null}
      {tab === "hierarchy" ? <HierarchyTable report={report} /> : null}
      {tab === "iocs" ? (
        <IocPromotePanel
          report={report}
          selection={selection}
          promoteMessage={promoteMessage}
          busy={busy}
          onToggle={(kind, value) => setSelection((current) => toggleIocValue(current, kind, value))}
          onSelectAll={() => report && setSelection(selectAllIocs(report.iocs))}
          onPromote={() => void promote()}
        />
      ) : null}
    </section>
  );
}

function PacketList({
  packets,
  selectedNumber,
  onSelect,
}: {
  packets: PcapPacket[];
  selectedNumber: number | null;
  onSelect: (number: number) => void;
}) {
  return (
    <div
      className="min-h-0 overflow-auto border-b"
      style={{ borderColor: "var(--border)" }}
      data-testid="pcap-packet-list"
      tabIndex={0}
      role="region"
      aria-label="Packet list"
    >
      <table className="w-full border-collapse text-left text-[12px]">
        <thead className="sticky top-0" style={{ background: "var(--bg-2)" }}>
          <tr>
            {["#", "Time", "Source", "Destination", "Proto", "Len", "Info"].map((label) => (
              <th key={label} className="px-2 py-1 font-medium" style={{ color: "var(--text-muted)" }}>
                {label}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {packets.map((packet) => {
            const selected = packet.number === selectedNumber;
            return (
              <tr
                key={packet.number}
                data-testid="pcap-packet-row"
                className="cursor-pointer"
                style={{ background: protocolRowBackground(packet.protocol, selected) }}
                onClick={() => onSelect(packet.number)}
              >
                <td className="px-2 py-0.5 font-mono">{packet.number}</td>
                <td className="px-2 py-0.5 font-mono">{packet.time_label}</td>
                <td className="px-2 py-0.5 font-mono">{packet.src}</td>
                <td className="px-2 py-0.5 font-mono">{packet.dst}</td>
                <td className="px-2 py-0.5 font-semibold" style={{ color: protocolTone(packet.protocol) }}>
                  {packet.protocol}
                </td>
                <td className="px-2 py-0.5 font-mono">{packet.length}</td>
                <td className="px-2 py-0.5">{packet.info}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

function ProtocolTree({
  packet,
  collapsed,
  onToggle,
}: {
  packet: PcapPacket | null;
  collapsed: Record<string, boolean>;
  onToggle: (name: string) => void;
}) {
  return (
    <div
      className="min-h-0 overflow-auto border-b px-3 py-2"
      style={{ borderColor: "var(--border)" }}
      data-testid="pcap-protocol-tree"
      tabIndex={0}
      role="region"
      aria-label="Protocol tree"
    >
      <div className="mb-1 text-[11px] uppercase tracking-wide" style={{ color: "var(--text-muted)" }}>
        Protocol Tree
      </div>
      {!packet ? (
        <div className="text-[12px]" style={{ color: "var(--text-faint)" }}>
          Select a packet
        </div>
      ) : (
        packet.layers.map((layer) => {
          const closed = collapsed[layer.name] === true;
          return (
            <div key={layer.name} className="mb-1">
              <button
                type="button"
                className="text-left text-[12px] font-semibold"
                onClick={() => onToggle(layer.name)}
              >
                {closed ? "▸" : "▾"} {layer.name}
              </button>
              {closed
                ? null
                : layer.fields.map((field) => (
                    <div key={`${layer.name}:${field.name}`} className="pl-4 font-mono text-[11px]">
                      <span style={{ color: "var(--text-muted)" }}>{field.name}: </span>
                      {field.value}
                    </div>
                  ))}
            </div>
          );
        })
      )}
    </div>
  );
}

function HexViewer({ packet }: { packet: PcapPacket | null }) {
  const rows = packet ? hexDumpRows(packet.hex, packet.ascii) : [];
  return (
    <div
      className="min-h-0 overflow-auto px-3 py-2"
      data-testid="pcap-hex-viewer"
      tabIndex={0}
      role="region"
      aria-label="Hex and ASCII dump"
    >
      <div className="mb-1 text-[11px] uppercase tracking-wide" style={{ color: "var(--text-muted)" }}>
        Hex & ASCII
      </div>
      <pre className="font-mono text-[11px] leading-5" style={{ color: "var(--text)" }}>
        {rows.map((row) => `${row.offset}  ${row.hex}  ${row.ascii}`).join("\n")}
      </pre>
    </div>
  );
}

function FlowsTable({ report }: { report: PcapAnalysisReport | null }) {
  return (
    <div
      className="min-h-0 flex-1 overflow-auto px-3 py-2"
      data-testid="pcap-flows"
      tabIndex={0}
      role="region"
      aria-label="Flow table"
    >
      <table className="w-full border-collapse text-left text-[12px]">
        <thead>
          <tr>
            {["Source", "Destination", "Proto", "Packets", "Bytes", "Duration ms", "L7", "Beaconing"].map(
              (label) => (
                <th key={label} className="px-2 py-1" style={{ color: "var(--text-muted)" }}>
                  {label}
                </th>
              ),
            )}
          </tr>
        </thead>
        <tbody>
          {(report?.flows ?? []).map((flow) => (
            <tr key={`${flow.src_ip}:${flow.src_port}-${flow.dst_ip}:${flow.dst_port}-${flow.protocol}`}>
              <td className="px-2 py-0.5 font-mono">
                {flow.src_ip}:{flow.src_port}
              </td>
              <td className="px-2 py-0.5 font-mono">
                {flow.dst_ip}:{flow.dst_port}
              </td>
              <td className="px-2 py-0.5">{flow.protocol}</td>
              <td className="px-2 py-0.5">{flow.packets}</td>
              <td className="px-2 py-0.5">{flow.bytes}</td>
              <td className="px-2 py-0.5">{flow.duration_ms}</td>
              <td className="px-2 py-0.5">{flow.l7_protocols.join(", ")}</td>
              <td className="px-2 py-0.5">
                {flow.beaconing_score.toFixed(2)} · {beaconingLabel(flow.beaconing_score)}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function HierarchyTable({ report }: { report: PcapAnalysisReport | null }) {
  return (
    <div
      className="min-h-0 flex-1 overflow-auto px-3 py-2"
      data-testid="pcap-hierarchy"
      tabIndex={0}
      role="region"
      aria-label="Protocol hierarchy"
    >
      <table className="w-full border-collapse text-left text-[12px]">
        <thead>
          <tr>
            {["Protocol", "Packets", "Bytes", "%"].map((label) => (
              <th key={label} className="px-2 py-1" style={{ color: "var(--text-muted)" }}>
                {label}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {(report?.protocol_hierarchy ?? []).map((row) => (
            <tr key={row.protocol}>
              <td className="px-2 py-0.5">{row.protocol}</td>
              <td className="px-2 py-0.5">{row.packets}</td>
              <td className="px-2 py-0.5">{row.bytes}</td>
              <td className="px-2 py-0.5">{row.pct.toFixed(1)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function IocPromotePanel({
  report,
  selection,
  promoteMessage,
  busy,
  onToggle,
  onSelectAll,
  onPromote,
}: {
  report: PcapAnalysisReport | null;
  selection: PcapIocSelection;
  promoteMessage: string | null;
  busy: boolean;
  onToggle: (kind: PcapIocKind, value: string) => void;
  onSelectAll: () => void;
  onPromote: () => void;
}) {
  return (
    <div
      className="min-h-0 flex-1 overflow-auto px-3 py-2"
      data-testid="pcap-iocs"
      tabIndex={0}
      role="region"
      aria-label="Extracted IOCs"
    >
      <div className="mb-2 flex gap-2">
        <button
          type="button"
          className={CONTROL}
          style={{ borderColor: "var(--border-strong)", background: "var(--bg-2)" }}
          onClick={onSelectAll}
        >
          Select all extracted IOCs
        </button>
        <button
          type="button"
          data-testid="pcap-promote"
          className={CONTROL}
          style={{ borderColor: "var(--accent)", background: "var(--accent-soft)" }}
          disabled={busy || selectedIocCount(selection) === 0}
          onClick={onPromote}
        >
          Promote Selected to Case (EXT)
        </button>
      </div>
      {promoteMessage ? (
        <div className="mb-2 text-[12px]" data-testid="pcap-promote-message">
          {promoteMessage}
        </div>
      ) : null}
      {PCAP_IOC_KINDS.map((kind) => (
        <div key={kind.id} className="mb-3">
          <div className="mb-1 text-[11px] uppercase" style={{ color: "var(--text-muted)" }}>
            {kind.label}
          </div>
          {(report?.iocs[kind.id] ?? []).map((value) => (
            <label key={value} className="mr-3 inline-flex items-center gap-1 text-[12px]">
              <input
                type="checkbox"
                checked={selection[kind.id].includes(value)}
                onChange={() => onToggle(kind.id, value)}
              />
              <span className="font-mono">{value}</span>
            </label>
          ))}
        </div>
      ))}
    </div>
  );
}

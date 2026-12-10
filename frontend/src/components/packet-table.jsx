import { useEffect, useMemo, useState } from "react";
import { ArrowDown, ArrowUp, ChevronLeft, ChevronRight, FileDown, Inbox, Search, ShieldBan } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Input, NativeSelect } from "@/components/ui/input";
import { Segmented } from "@/components/ui/segmented";
import { Sheet, SheetContent } from "@/components/ui/sheet";
import { Skeleton } from "@/components/ui/skeleton";
import { cn, colorFor, packetTime } from "@/lib/utils";

const PAGE_SIZE = 50;

const COLUMNS = [
  { key: "packetId", label: "#", get: (p) => p.packetId },
  { key: "time", label: "Time", get: (p) => packetTime(p) },
  { key: "src", label: "Source", get: (p) => `${p.srcIp}:${p.srcPort}` },
  { key: "dst", label: "Destination", get: (p) => `${p.dstIp}:${p.dstPort}` },
  { key: "protocol", label: "Proto", get: (p) => p.protocol },
  { key: "app", label: "Application", get: (p) => p.app },
  { key: "sni", label: "SNI / Host", get: (p) => p.sni || "" },
  { key: "length", label: "Bytes", get: (p) => p.length, right: true },
  { key: "action", label: "Decision", get: (p) => p.action }
];

function Field({ label, children }) {
  return (
    <div className="flex items-start justify-between gap-4 border-b py-2.5 text-sm last:border-0">
      <span className="text-muted-foreground">{label}</span>
      <span className="mono break-all text-right">{children}</span>
    </div>
  );
}

export default function PacketTable({
  analysis, isRunning, searchQuery, protocolFilter, actionFilter,
  onSearchChange, onProtocolChange, onActionChange, onAddRule
}) {
  const packets = analysis?.packets ?? [];
  const [appFilter, setAppFilter] = useState("ALL");
  const [sort, setSort] = useState({ key: "packetId", dir: "asc" });
  const [page, setPage] = useState(0);
  const [selected, setSelected] = useState(null);
  const [notice, setNotice] = useState("");

  const t0 = useMemo(() => packets.reduce((m, p) => Math.min(m, packetTime(p)), Infinity), [packets]);
  const apps = useMemo(() => [...new Set(packets.map((p) => p.app))].sort(), [packets]);

  const rows = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    const col = COLUMNS.find((c) => c.key === sort.key);
    const list = packets.filter((p) => {
      if (protocolFilter !== "ALL" && p.protocol !== protocolFilter) return false;
      if (actionFilter !== "ALL" && p.action !== actionFilter) return false;
      if (appFilter !== "ALL" && p.app !== appFilter) return false;
      if (q && !`${p.srcIp}:${p.srcPort} ${p.dstIp}:${p.dstPort} ${p.app} ${p.sni}`.toLowerCase().includes(q)) return false;
      return true;
    });
    const dir = sort.dir === "asc" ? 1 : -1;
    return list.sort((a, b) => {
      const x = col.get(a);
      const y = col.get(b);
      return (x < y ? -1 : x > y ? 1 : 0) * dir;
    });
  }, [packets, searchQuery, protocolFilter, actionFilter, appFilter, sort]);

  useEffect(() => setPage(0), [searchQuery, protocolFilter, actionFilter, appFilter, sort, analysis]);

  const pages = Math.max(1, Math.ceil(rows.length / PAGE_SIZE));
  const visible = rows.slice(page * PAGE_SIZE, (page + 1) * PAGE_SIZE);

  function toggleSort(key) {
    setSort((s) => (s.key === key ? { key, dir: s.dir === "asc" ? "desc" : "asc" } : { key, dir: "asc" }));
  }

  function exportCsv() {
    const head = "packet,time_s,src,dst,protocol,app,sni,bytes,action";
    const body = rows.map((p) =>
      [p.packetId, (packetTime(p) - t0).toFixed(6), `${p.srcIp}:${p.srcPort}`, `${p.dstIp}:${p.dstPort}`, p.protocol, p.app, p.sni || "", p.length, p.action]
        .map((v) => `"${String(v).replace(/"/g, '""')}"`)
        .join(",")
    );
    const url = URL.createObjectURL(new Blob([[head, ...body].join("\n")], { type: "text/csv" }));
    const a = Object.assign(document.createElement("a"), { href: url, download: "packets.csv" });
    a.click();
    URL.revokeObjectURL(url);
  }

  async function quickBlock(type, value) {
    try {
      await onAddRule(type, value);
      setNotice(`Blocked ${type}: ${value}. Re-run the analysis to apply.`);
    } catch (err) {
      setNotice(err.message);
    }
  }

  return (
    <Card className="overflow-hidden">
      <div className="flex flex-wrap items-center gap-2 border-b p-3">
        <div className="relative min-w-56 flex-1">
          <Search className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-muted-foreground" />
          <Input
            type="search"
            aria-label="Filter packets"
            placeholder="Filter by IP, port, SNI or app"
            className="pl-9"
            value={searchQuery}
            onChange={(e) => onSearchChange(e.target.value)}
          />
        </div>
        <Segmented
          label="Protocol"
          value={protocolFilter}
          onChange={onProtocolChange}
          options={[{ value: "ALL", label: "All" }, { value: "TCP", label: "TCP" }, { value: "UDP", label: "UDP" }]}
        />
        <Segmented
          label="Decision"
          value={actionFilter}
          onChange={onActionChange}
          options={[{ value: "ALL", label: "Any" }, { value: "FORWARD", label: "Forwarded" }, { value: "DROP", label: "Dropped" }]}
        />
        <NativeSelect aria-label="Application" value={appFilter} onChange={(e) => setAppFilter(e.target.value)} className="h-8 text-xs">
          <option value="ALL">All apps</option>
          {apps.map((a) => <option key={a} value={a}>{a}</option>)}
        </NativeSelect>
        <Button size="sm" variant="outline" onClick={exportCsv} disabled={!rows.length}>
          <FileDown /> CSV
        </Button>
      </div>

      {isRunning ? (
        <div className="space-y-2 p-4">{Array.from({ length: 8 }, (_, i) => <Skeleton key={i} className="h-8" />)}</div>
      ) : !analysis || rows.length === 0 ? (
        <div className="flex h-56 flex-col items-center justify-center gap-2 text-center text-muted-foreground">
          <Inbox className="size-6 opacity-60" />
          <p className="text-sm">{!analysis ? "Waiting for a capture to inspect." : "No packets match the active filters."}</p>
        </div>
      ) : (
        <div className="max-h-[34rem] overflow-auto">
          <table className="w-full text-left text-sm">
            <thead className="sticky top-0 z-10 bg-card text-xs text-muted-foreground shadow-[0_1px_0_var(--border)]">
              <tr>
                {COLUMNS.map((c) => (
                  <th key={c.key} className={cn("whitespace-nowrap px-3 py-2.5 font-medium", c.right && "text-right")}>
                    <button type="button" onClick={() => toggleSort(c.key)} className="inline-flex cursor-pointer items-center gap-1 hover:text-foreground">
                      {c.label}
                      {sort.key === c.key ? (sort.dir === "asc" ? <ArrowUp className="size-3" /> : <ArrowDown className="size-3" />) : null}
                    </button>
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {visible.map((p) => (
                <tr
                  key={p.packetId}
                  onClick={() => { setSelected(p); setNotice(""); }}
                  className={cn("cursor-pointer border-b border-border/60 hover:bg-accent/60", p.action === "DROP" && "bg-destructive/5")}
                >
                  <td className="mono px-3 py-2 text-muted-foreground">{p.packetId}</td>
                  <td className="mono whitespace-nowrap px-3 py-2 text-xs text-muted-foreground">+{(packetTime(p) - t0).toFixed(4)}s</td>
                  <td className="mono whitespace-nowrap px-3 py-2 text-xs">{p.srcIp}:{p.srcPort}</td>
                  <td className="mono whitespace-nowrap px-3 py-2 text-xs">{p.dstIp}:{p.dstPort}</td>
                  <td className="px-3 py-2"><Badge variant={p.protocol === "TCP" ? "default" : "muted"}>{p.protocol}</Badge></td>
                  <td className="whitespace-nowrap px-3 py-2">
                    <span className="mr-2 inline-block size-2 rounded-full align-middle" style={{ background: colorFor(p.app) }} />
                    {p.app}
                  </td>
                  <td className="mono max-w-56 truncate px-3 py-2 text-xs text-muted-foreground">{p.sni || "–"}</td>
                  <td className="mono px-3 py-2 text-right text-xs">{p.length}</td>
                  <td className="px-3 py-2">
                    <Badge variant={p.action === "DROP" ? "danger" : "success"}>{p.action === "DROP" ? "Dropped" : "Forwarded"}</Badge>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {analysis ? (
        <div className="flex items-center justify-between border-t px-4 py-2.5 text-xs text-muted-foreground">
          <span className="mono">{rows.length.toLocaleString()} of {packets.length.toLocaleString()} packets</span>
          <div className="flex items-center gap-2">
            <span className="mono">Page {page + 1} / {pages}</span>
            <Button size="icon" variant="ghost" className="size-7" disabled={page === 0} onClick={() => setPage((p) => p - 1)} aria-label="Previous page">
              <ChevronLeft />
            </Button>
            <Button size="icon" variant="ghost" className="size-7" disabled={page >= pages - 1} onClick={() => setPage((p) => p + 1)} aria-label="Next page">
              <ChevronRight />
            </Button>
          </div>
        </div>
      ) : null}

      <Sheet open={!!selected} onOpenChange={(o) => !o && setSelected(null)}>
        {selected ? (
          <SheetContent title={`Packet #${selected.packetId}`} description={`${selected.protocol} · ${selected.length} bytes · +${(packetTime(selected) - t0).toFixed(6)}s`}>
            <Badge variant={selected.action === "DROP" ? "danger" : "success"} className="mb-3">
              {selected.action === "DROP" ? "Dropped by rule" : "Forwarded"}
            </Badge>
            <div>
              <Field label="Source">{selected.srcIp}:{selected.srcPort}</Field>
              <Field label="Destination">{selected.dstIp}:{selected.dstPort}</Field>
              <Field label="Protocol">{selected.protocol}</Field>
              <Field label="Application">{selected.app}</Field>
              <Field label="SNI / Host">{selected.sni || "–"}</Field>
              <Field label="Length">{selected.length} B</Field>
              <Field label="Timestamp">{selected.timestampSec}.{String(selected.timestampUsec).padStart(6, "0")}</Field>
            </div>

            <p className="mb-2 mt-6 flex items-center gap-2 text-xs font-medium text-muted-foreground">
              <ShieldBan className="size-4" /> Quick block
            </p>
            <div className="flex flex-wrap gap-2">
              {selected.app && selected.app !== "Unknown" ? (
                <Button size="sm" variant="destructive" onClick={() => quickBlock("app", selected.app)}>App: {selected.app}</Button>
              ) : null}
              <Button size="sm" variant="destructive" onClick={() => quickBlock("ip", selected.srcIp)}>Source IP</Button>
              {selected.sni ? <Button size="sm" variant="destructive" onClick={() => quickBlock("domain", selected.sni)}>Domain</Button> : null}
              <Button size="sm" variant="destructive" onClick={() => quickBlock("port", String(selected.dstPort))}>Port {selected.dstPort}</Button>
            </div>
            {notice ? <p role="status" className="mt-3 text-xs text-muted-foreground">{notice}</p> : null}
          </SheetContent>
        ) : null}
      </Sheet>
    </Card>
  );
}

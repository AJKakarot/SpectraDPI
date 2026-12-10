import { Area, AreaChart, Bar, BarChart, CartesianGrid, Cell, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { Globe, ScanLine } from "lucide-react";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { colorFor, packetTime } from "@/lib/utils";

const tooltipStyle = {
  background: "var(--popover)",
  border: "1px solid var(--border)",
  borderRadius: 8,
  fontSize: 12,
  color: "var(--popover-foreground)"
};
const axis = { stroke: "var(--muted-foreground)", fontSize: 11, tickLine: false, axisLine: false };

function buildTimeline(packets, buckets = 28) {
  if (!packets.length) return [];
  let t0 = Infinity;
  let t1 = -Infinity;
  for (const p of packets) {
    const t = packetTime(p);
    if (t < t0) t0 = t;
    if (t > t1) t1 = t;
  }
  const span = Math.max(t1 - t0, 1e-6);
  const rows = Array.from({ length: buckets }, (_, i) => ({
    label: `${((i / buckets) * span).toFixed(2)}s`,
    forwarded: 0,
    dropped: 0
  }));
  for (const p of packets) {
    const i = Math.min(buckets - 1, Math.floor(((packetTime(p) - t0) / span) * buckets));
    rows[i][p.action === "DROP" ? "dropped" : "forwarded"] += 1;
  }
  return rows;
}

function Empty({ icon: Icon, text }) {
  return (
    <div className="flex h-40 flex-col items-center justify-center gap-2 text-center text-sm text-muted-foreground">
      <Icon className="size-5 opacity-60" />
      <p className="max-w-56 text-xs">{text}</p>
    </div>
  );
}

export default function Overview({ analysis: a }) {
  if (!a) {
    return (
      <Card>
        <Empty icon={ScanLine} text="Run the sample capture or upload a PCAP to see traffic, applications and worker telemetry." />
      </Card>
    );
  }

  const timeline = buildTimeline(a.packets);
  const proto = [
    { name: "TCP", value: a.tcpPackets, color: "var(--chart-1)" },
    { name: "UDP", value: a.udpPackets, color: "var(--chart-2)" }
  ];
  const threads = [...a.lbStats, ...a.fpStats];

  return (
    <div className="grid gap-4 lg:grid-cols-3">
      <Card className="lg:col-span-2">
        <CardHeader>
          <div>
            <CardTitle>Traffic timeline</CardTitle>
            <CardDescription>Packets per time slice, split by rule decision · {a.durationMs} ms engine time</CardDescription>
          </div>
        </CardHeader>
        <CardContent className="h-64">
          <ResponsiveContainer width="100%" height="100%">
            <AreaChart data={timeline} margin={{ left: -20, right: 4, top: 8 }}>
              <defs>
                <linearGradient id="gF" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="var(--chart-1)" stopOpacity={0.45} />
                  <stop offset="100%" stopColor="var(--chart-1)" stopOpacity={0} />
                </linearGradient>
                <linearGradient id="gD" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="var(--chart-5)" stopOpacity={0.5} />
                  <stop offset="100%" stopColor="var(--chart-5)" stopOpacity={0} />
                </linearGradient>
              </defs>
              <CartesianGrid vertical={false} stroke="var(--border)" />
              <XAxis dataKey="label" {...axis} interval="preserveStartEnd" minTickGap={32} />
              <YAxis {...axis} allowDecimals={false} />
              <Tooltip contentStyle={tooltipStyle} cursor={{ stroke: "var(--border)" }} />
              <Area type="monotone" dataKey="forwarded" name="Forwarded" stroke="var(--chart-1)" fill="url(#gF)" strokeWidth={2} />
              <Area type="monotone" dataKey="dropped" name="Dropped" stroke="var(--chart-5)" fill="url(#gD)" strokeWidth={2} />
            </AreaChart>
          </ResponsiveContainer>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <div>
            <CardTitle>Transport protocols</CardTitle>
            <CardDescription>TCP vs UDP packet share</CardDescription>
          </div>
        </CardHeader>
        <CardContent>
          <div className="h-44">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie data={proto} dataKey="value" nameKey="name" innerRadius={48} outerRadius={70} paddingAngle={3} stroke="none">
                  {proto.map((p) => <Cell key={p.name} fill={p.color} />)}
                </Pie>
                <Tooltip contentStyle={tooltipStyle} />
              </PieChart>
            </ResponsiveContainer>
          </div>
          <div className="mt-2 flex justify-center gap-5 text-xs">
            {proto.map((p) => (
              <span key={p.name} className="flex items-center gap-1.5">
                <span className="size-2 rounded-full" style={{ background: p.color }} />
                {p.name} <span className="mono text-muted-foreground">{p.value.toLocaleString()}</span>
              </span>
            ))}
          </div>
        </CardContent>
      </Card>

      <Card className="lg:col-span-2">
        <CardHeader>
          <div>
            <CardTitle>Application classification</CardTitle>
            <CardDescription>{a.classifiedConnections} classified · {a.unidentifiedConnections} unidentified flows</CardDescription>
          </div>
        </CardHeader>
        <CardContent className="space-y-3">
          {a.appDistribution.length === 0 ? (
            <Empty icon={ScanLine} text="No flows were classified in this capture." />
          ) : (
            a.appDistribution.map((item) => (
              <div key={item.app} className="grid grid-cols-[7rem_1fr_6.5rem] items-center gap-3 text-sm">
                <span className="truncate">{item.app}</span>
                <div className="h-2 overflow-hidden rounded-full bg-muted">
                  <div
                    className="h-full rounded-full transition-all"
                    style={{ width: `${Math.max(2, Math.min(100, item.percentage))}%`, background: colorFor(item.app) }}
                  />
                </div>
                <span className="mono text-right text-xs text-muted-foreground">
                  {item.connections} · {item.percentage.toFixed(1)}%
                </span>
              </div>
            ))
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <div>
            <CardTitle>Detected domains</CardTitle>
            <CardDescription>TLS SNI and HTTP Host headers</CardDescription>
          </div>
        </CardHeader>
        <CardContent className="max-h-64 space-y-1 overflow-y-auto">
          {a.topDomains.length === 0 ? (
            <Empty icon={Globe} text="No SNI or Host headers were found." />
          ) : (
            a.topDomains.slice(0, 12).map((d) => (
              <div key={d.domain} className="flex items-center justify-between gap-3 rounded-md px-2 py-1.5 text-sm hover:bg-accent">
                <span className="mono truncate text-xs">{d.domain}</span>
                <span className="mono text-xs text-muted-foreground">{d.connections}</span>
              </div>
            ))
          )}
        </CardContent>
      </Card>

      <Card className="lg:col-span-3">
        <CardHeader>
          <div>
            <CardTitle>Thread pipeline</CardTitle>
            <CardDescription>Packets handled per load balancer and fast-path worker</CardDescription>
          </div>
        </CardHeader>
        <CardContent className="h-48">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={threads} margin={{ left: -20, right: 4, top: 8 }}>
              <CartesianGrid vertical={false} stroke="var(--border)" />
              <XAxis dataKey="name" {...axis} />
              <YAxis {...axis} allowDecimals={false} />
              <Tooltip contentStyle={tooltipStyle} cursor={{ fill: "var(--accent)" }} />
              <Bar dataKey="count" name="Packets" radius={[4, 4, 0, 0]}>
                {threads.map((t) => <Cell key={t.name} fill={t.name.startsWith("LB") ? "var(--chart-2)" : "var(--chart-1)"} />)}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </CardContent>
      </Card>
    </div>
  );
}

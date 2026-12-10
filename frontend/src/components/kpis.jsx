import { ArrowRightLeft, Ban, Database, Gauge, GitBranch, Package } from "lucide-react";
import { Card } from "@/components/ui/card";
import { formatBytes } from "@/api.js";

export default function Kpis({ analysis: a }) {
  const items = [
    { label: "Total packets", value: a ? a.totalPackets.toLocaleString() : "0", icon: Package },
    { label: "Forwarded", value: a ? a.forwardedPackets.toLocaleString() : "0", icon: ArrowRightLeft, tone: "text-success" },
    { label: "Dropped", value: a ? a.droppedPackets.toLocaleString() : "0", icon: Ban, tone: "text-destructive" },
    { label: "Drop rate", value: a ? `${a.dropRate.toFixed(1)}%` : "0.0%", icon: Gauge },
    { label: "Active flows", value: a ? a.activeConnections.toLocaleString() : "0", icon: GitBranch },
    { label: "Total bytes", value: a ? formatBytes(a.totalBytes) : "0 B", icon: Database }
  ];

  return (
    <section aria-label="Capture statistics" className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
      {items.map(({ label, value, icon: Icon, tone }) => (
        <Card key={label} className="p-4">
          <div className="flex items-center justify-between text-muted-foreground">
            <span className="text-xs font-medium">{label}</span>
            <Icon className={`size-4 ${tone ?? ""}`} />
          </div>
          <p className="mono mt-2 text-2xl font-semibold tracking-tight">{value}</p>
        </Card>
      ))}
    </section>
  );
}

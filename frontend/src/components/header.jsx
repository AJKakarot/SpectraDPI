import { useEffect, useState } from "react";
import { Download, Moon, Network, Sun } from "lucide-react";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";

export default function Header({ statusMessage, isRunning, downloadUrl }) {
  const [dark, setDark] = useState(() => localStorage.getItem("theme") !== "light");

  useEffect(() => {
    document.documentElement.classList.toggle("dark", dark);
    localStorage.setItem("theme", dark ? "dark" : "light");
  }, [dark]);

  return (
    <header className="sticky top-0 z-40 border-b bg-background/80 backdrop-blur-md">
      <div className="mx-auto flex h-14 max-w-7xl items-center justify-between gap-4 px-4 sm:px-6">
        <div className="flex items-center gap-2.5">
          <div className="grid size-8 place-items-center rounded-lg bg-primary/15 text-primary">
            <Network className="size-4" />
          </div>
          <div className="leading-tight">
            <p className="text-sm font-semibold">SpectraDPI</p>
            <p className="hidden text-[11px] text-muted-foreground sm:block">Deep packet inspection console</p>
          </div>
        </div>

        <div className="flex items-center gap-2">
          <div role="status" className="hidden items-center gap-2 rounded-full border bg-card px-3 py-1 text-xs text-muted-foreground md:flex">
            <span className={cn("size-2 rounded-full", isRunning ? "animate-pulse bg-chart-3" : "bg-success")} />
            <span className="max-w-64 truncate">{statusMessage}</span>
          </div>
          {downloadUrl ? (
            <Button asChild size="sm" variant="outline">
              <a href={downloadUrl} download>
                <Download /> Filtered PCAP
              </a>
            </Button>
          ) : null}
          <Button size="icon" variant="ghost" onClick={() => setDark((d) => !d)} aria-label="Toggle theme">
            {dark ? <Sun /> : <Moon />}
          </Button>
        </div>
      </div>
    </header>
  );
}

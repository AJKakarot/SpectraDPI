import { useRef, useState } from "react";
import { FileUp, Loader2, Play, ScanSearch } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Segmented } from "@/components/ui/segmented";
import { cn } from "@/lib/utils";
import { formatBytes } from "@/api.js";

const THREADS = [1, 2, 3, 4].map((n) => ({ value: n, label: String(n) }));

export default function SourcePanel({
  sampleInfo, selectedFile, onFileChange, lbs, fps, onLbsChange, onFpsChange,
  isRunning, captureError, onRunSample, onRunUpload
}) {
  const inputRef = useRef(null);
  const [dragging, setDragging] = useState(false);

  function onDrop(e) {
    e.preventDefault();
    setDragging(false);
    const file = e.dataTransfer.files?.[0];
    if (file) onFileChange(file);
  }

  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>Capture source</CardTitle>
          <CardDescription>
            {sampleInfo.sampleAvailable
              ? `Sample: ${sampleInfo.sampleName} (${formatBytes(sampleInfo.sampleBytes)})`
              : "No sample PCAP found on the server"}
          </CardDescription>
        </div>
      </CardHeader>
      <CardContent className="grid gap-5 lg:grid-cols-[1.3fr_1fr]">
        <button
          type="button"
          onClick={() => inputRef.current?.click()}
          onDragOver={(e) => { e.preventDefault(); setDragging(true); }}
          onDragLeave={() => setDragging(false)}
          onDrop={onDrop}
          className={cn(
            "flex min-h-36 cursor-pointer flex-col items-center justify-center gap-2 rounded-lg border-2 border-dashed px-4 text-center transition-colors hover:border-primary/60 hover:bg-primary/5",
            dragging && "border-primary bg-primary/10"
          )}
        >
          <FileUp className="size-6 text-primary" />
          {selectedFile ? (
            <>
              <span className="mono text-sm font-medium">{selectedFile.name}</span>
              <span className="text-xs text-muted-foreground">{formatBytes(selectedFile.size)} · click to replace</span>
            </>
          ) : (
            <>
              <span className="text-sm font-medium">Drop a .pcap file here</span>
              <span className="text-xs text-muted-foreground">or click to browse your disk</span>
            </>
          )}
          <input
            ref={inputRef}
            type="file"
            accept=".pcap,.cap"
            className="hidden"
            onChange={(e) => onFileChange(e.target.files?.[0] ?? null)}
          />
        </button>

        <div className="flex flex-col justify-between gap-4">
          <div className="grid grid-cols-2 gap-3">
            <div className="space-y-1.5">
              <p className="text-xs font-medium text-muted-foreground">Load balancers</p>
              <Segmented label="Load balancers" value={lbs} onChange={onLbsChange} options={THREADS} />
            </div>
            <div className="space-y-1.5">
              <p className="text-xs font-medium text-muted-foreground">Fast path / LB</p>
              <Segmented label="Fast paths per load balancer" value={fps} onChange={onFpsChange} options={THREADS} />
            </div>
          </div>

          {captureError ? (
            <p role="alert" className="text-xs text-destructive">{captureError}</p>
          ) : null}

          <div className="flex flex-wrap gap-2">
            <Button disabled={isRunning || !selectedFile} onClick={onRunUpload}>
              {isRunning ? <Loader2 className="animate-spin" /> : <ScanSearch />} Analyze file
            </Button>
            <Button variant="secondary" disabled={isRunning || !sampleInfo.sampleAvailable} onClick={onRunSample}>
              <Play /> Run sample
            </Button>
          </div>
        </div>
      </CardContent>
    </Card>
  );
}

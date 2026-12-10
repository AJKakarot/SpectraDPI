import { useEffect, useState } from "react";
import {
  addRule,
  analyzeSample,
  analyzeUpload,
  clearAllRules,
  getApps,
  getHealth,
  getRules,
  removeRule
} from "@/api.js";
import { AlertTriangle, LayoutDashboard, ListTree, Shield } from "lucide-react";
import Header from "@/components/header.jsx";
import Kpis from "@/components/kpis.jsx";
import Overview from "@/components/overview.jsx";
import PacketTable from "@/components/packet-table.jsx";
import RulesPanel from "@/components/rules-panel.jsx";
import SourcePanel from "@/components/source-panel.jsx";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";

function readInitialFilters() {
  const params = new URLSearchParams(window.location.search);
  return {
    q: params.get("q") || "",
    proto: params.get("proto") || "ALL",
    action: params.get("action") || "ALL"
  };
}

export default function App() {
  const initialFilters = readInitialFilters();

  const [sampleInfo, setSampleInfo] = useState({
    sampleAvailable: false,
    sampleName: "",
    sampleBytes: 0
  });
  const [apps, setApps] = useState([]);
  const [rules, setRules] = useState({
    blockedIps: [],
    blockedApps: [],
    blockedDomains: [],
    blockedPorts: []
  });

  const [selectedFile, setSelectedFile] = useState(null);
  const [lbs, setLbs] = useState(2);
  const [fps, setFps] = useState(2);

  const [isRunning, setIsRunning] = useState(false);
  const [statusMessage, setStatusMessage] = useState("Ready to inspect a capture");
  const [captureError, setCaptureError] = useState("");
  const [globalError, setGlobalError] = useState("");
  const [analysis, setAnalysis] = useState(null);

  const [searchQuery, setSearchQuery] = useState(initialFilters.q);
  const [protocolFilter, setProtocolFilter] = useState(initialFilters.proto);
  const [actionFilter, setActionFilter] = useState(initialFilters.action);

  useEffect(() => {
    let active = true;
    async function load() {
      try {
        const [health, appList, ruleState] = await Promise.all([
          getHealth(),
          getApps(),
          getRules()
        ]);
        if (!active) return;
        setSampleInfo(health);
        setApps(appList);
        setRules(ruleState);
      } catch (err) {
        if (active) setGlobalError(err.message);
      }
    }
    load();
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    if (searchQuery.trim()) params.set("q", searchQuery.trim());
    else params.delete("q");

    if (protocolFilter !== "ALL") params.set("proto", protocolFilter);
    else params.delete("proto");

    if (actionFilter !== "ALL") params.set("action", actionFilter);
    else params.delete("action");

    const qs = params.toString();
    const nextUrl = qs ? `${window.location.pathname}?${qs}` : window.location.pathname;
    window.history.replaceState(null, "", nextUrl);
  }, [searchQuery, protocolFilter, actionFilter]);

  async function handleAddRule(type, value) {
    const updated = await addRule(type, value);
    setRules(updated);
  }

  async function handleRemoveRule(type, value) {
    try {
      const updated = await removeRule(type, value);
      setRules(updated);
    } catch (err) {
      setGlobalError(err.message);
    }
  }

  async function handleClearRules() {
    try {
      const updated = await clearAllRules();
      setRules(updated);
    } catch (err) {
      setGlobalError(err.message);
    }
  }

  async function handleRunSample() {
    setCaptureError("");
    setGlobalError("");
    setIsRunning(true);
    setStatusMessage("Inspecting test_dpi.pcap...");
    try {
      const result = await analyzeSample(lbs, fps);
      setAnalysis(result);
      setStatusMessage(`Inspected ${result.sourceName} in ${result.durationMs} ms`);
    } catch (err) {
      setStatusMessage("Inspection failed");
      setGlobalError(err.message);
    } finally {
      setIsRunning(false);
    }
  }

  async function handleRunUpload(e) {
    e.preventDefault();
    setCaptureError("");
    setGlobalError("");
    if (!selectedFile) {
      setCaptureError("Select a .pcap file before running analysis.");
      return;
    }
    setIsRunning(true);
    setStatusMessage(`Inspecting ${selectedFile.name}...`);
    try {
      const result = await analyzeUpload(selectedFile, lbs, fps);
      setAnalysis(result);
      setStatusMessage(`Inspected ${result.sourceName} in ${result.durationMs} ms`);
    } catch (err) {
      setStatusMessage("Inspection failed");
      setCaptureError(err.message);
    } finally {
      setIsRunning(false);
    }
  }

  const downloadUrl =
    analysis && analysis.outputAvailable
      ? `/api/jobs/${encodeURIComponent(analysis.jobId)}/output.pcap`
      : null;

  const ruleCount =
    rules.blockedApps.length + rules.blockedIps.length + rules.blockedDomains.length + rules.blockedPorts.length;

  return (
    <div className="min-h-screen">
      <Header statusMessage={statusMessage} isRunning={isRunning} downloadUrl={downloadUrl} />

      <main className="mx-auto max-w-7xl space-y-5 px-4 py-6 sm:px-6">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">Deep packet inspection</h1>
          <p className="mt-1 max-w-2xl text-sm text-muted-foreground">
            Multi-threaded TLS SNI, HTTP Host and DNS inspection for any PCAP capture, with live blocking rules.
          </p>
        </div>

        {globalError ? (
          <div role="alert" className="flex items-center justify-between gap-3 rounded-lg border border-destructive/30 bg-destructive/10 px-4 py-3 text-sm text-destructive">
            <span className="flex items-center gap-2"><AlertTriangle className="size-4" />{globalError}</span>
            <Button size="sm" variant="outline" onClick={handleRunSample}>Retry sample</Button>
          </div>
        ) : null}

        <SourcePanel
          sampleInfo={sampleInfo}
          selectedFile={selectedFile}
          onFileChange={(file) => { setSelectedFile(file); setCaptureError(""); }}
          lbs={lbs}
          fps={fps}
          onLbsChange={setLbs}
          onFpsChange={setFps}
          isRunning={isRunning}
          captureError={captureError}
          onRunSample={handleRunSample}
          onRunUpload={handleRunUpload}
        />

        <Kpis analysis={analysis} />

        <Tabs defaultValue="overview">
          <TabsList>
            <TabsTrigger value="overview"><LayoutDashboard /> Overview</TabsTrigger>
            <TabsTrigger value="packets"><ListTree /> Packets</TabsTrigger>
            <TabsTrigger value="rules"><Shield /> Rules {ruleCount ? <Badge>{ruleCount}</Badge> : null}</TabsTrigger>
          </TabsList>
          <TabsContent value="overview"><Overview analysis={analysis} /></TabsContent>
          <TabsContent value="packets">
            <PacketTable
              analysis={analysis}
              isRunning={isRunning}
              searchQuery={searchQuery}
              protocolFilter={protocolFilter}
              actionFilter={actionFilter}
              onSearchChange={setSearchQuery}
              onProtocolChange={setProtocolFilter}
              onActionChange={setActionFilter}
              onAddRule={handleAddRule}
            />
          </TabsContent>
          <TabsContent value="rules">
            <RulesPanel apps={apps} rules={rules} onAddRule={handleAddRule} onRemoveRule={handleRemoveRule} onClearRules={handleClearRules} />
          </TabsContent>
        </Tabs>
      </main>
    </div>
  );
}

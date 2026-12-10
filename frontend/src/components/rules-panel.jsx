import { useState } from "react";
import { Plus, ShieldCheck, Trash2, X } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input, NativeSelect } from "@/components/ui/input";
import { Segmented } from "@/components/ui/segmented";

const TYPES = [
  { value: "app", label: "App" },
  { value: "ip", label: "Source IP" },
  { value: "domain", label: "Domain" },
  { value: "port", label: "Port" }
];
const PLACEHOLDER = { ip: "192.168.1.50", domain: "*.tiktok.com", port: "443" };

export default function RulesPanel({ apps, rules, onAddRule, onRemoveRule, onClearRules }) {
  const [type, setType] = useState("app");
  const [app, setApp] = useState("YouTube");
  const [text, setText] = useState("");
  const [error, setError] = useState("");

  const groups = [
    { type: "app", label: "Applications", values: rules.blockedApps },
    { type: "ip", label: "Source IPs", values: rules.blockedIps },
    { type: "domain", label: "Domains", values: rules.blockedDomains },
    { type: "port", label: "Ports", values: rules.blockedPorts.map(String) }
  ];
  const total = groups.reduce((n, g) => n + g.values.length, 0);

  async function submit(e) {
    e.preventDefault();
    setError("");
    const value = type === "app" ? app : text.trim();
    if (!value) return setError("Enter a value to block.");
    try {
      await onAddRule(type, value);
      if (type !== "app") setText("");
    } catch (err) {
      setError(err.message);
    }
  }

  return (
    <div className="grid gap-4 lg:grid-cols-[1fr_1.2fr]">
      <Card>
        <CardHeader>
          <div>
            <CardTitle>Add blocking rule</CardTitle>
            <CardDescription>Rules apply the next time a capture is analyzed.</CardDescription>
          </div>
        </CardHeader>
        <CardContent>
          <form onSubmit={submit} noValidate className="space-y-4">
            <Segmented label="Rule type" value={type} onChange={(v) => { setType(v); setError(""); }} options={TYPES} />
            {type === "app" ? (
              <NativeSelect aria-label="Application" value={app} onChange={(e) => setApp(e.target.value)} className="w-full">
                {apps.map((a) => <option key={a} value={a}>{a}</option>)}
              </NativeSelect>
            ) : (
              <Input aria-label="Match value" placeholder={PLACEHOLDER[type]} value={text} onChange={(e) => setText(e.target.value)} aria-invalid={!!error} />
            )}
            {error ? <p role="alert" className="text-xs text-destructive">{error}</p> : null}
            <Button type="submit"><Plus /> Block</Button>
          </form>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <div>
            <CardTitle className="flex items-center gap-2">Active rules <Badge variant="muted">{total}</Badge></CardTitle>
            <CardDescription>Matching packets are dropped from the filtered output.</CardDescription>
          </div>
          <Button size="sm" variant="ghost" onClick={onClearRules} disabled={!total}><Trash2 /> Clear all</Button>
        </CardHeader>
        <CardContent aria-live="polite">
          {total === 0 ? (
            <div className="flex h-32 flex-col items-center justify-center gap-2 text-muted-foreground">
              <ShieldCheck className="size-5 opacity-60" />
              <p className="text-xs">No active rules. Everything is forwarded.</p>
            </div>
          ) : (
            <div className="space-y-4">
              {groups.filter((g) => g.values.length).map((g) => (
                <div key={g.type}>
                  <p className="mb-2 text-xs font-medium text-muted-foreground">{g.label}</p>
                  <div className="flex flex-wrap gap-2">
                    {g.values.map((v) => (
                      <span key={v} className="mono inline-flex items-center gap-1.5 rounded-md border bg-muted/50 py-1 pl-2.5 pr-1 text-xs">
                        {v}
                        <button
                          type="button"
                          aria-label={`Remove ${g.label} rule ${v}`}
                          onClick={() => onRemoveRule(g.type, v)}
                          className="cursor-pointer rounded p-0.5 text-muted-foreground hover:bg-destructive/20 hover:text-destructive"
                        >
                          <X className="size-3" />
                        </button>
                      </span>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}

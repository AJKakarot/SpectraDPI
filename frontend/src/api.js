async function fetchJson(url, options) {
  const res = await fetch(url, options);
  const contentType = res.headers.get("content-type") || "";
  const payload = contentType.includes("application/json") ? await res.json() : null;
  if (!res.ok) {
    const errMsg = payload && payload.error ? payload.error : `Request failed (${res.status})`;
    throw new Error(errMsg);
  }
  return payload;
}

export function getHealth() {
  return fetchJson("/api/health");
}

export function getApps() {
  return fetchJson("/api/apps");
}

export function getRules() {
  return fetchJson("/api/rules");
}

export function addRule(type, value) {
  return fetchJson("/api/rules", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ type, value })
  });
}

export function removeRule(type, value) {
  const params = new URLSearchParams({ type, value });
  return fetchJson(`/api/rules?${params.toString()}`, { method: "DELETE" });
}

export function clearAllRules() {
  return fetchJson("/api/rules/all", { method: "DELETE" });
}

export function analyzeSample(lbs, fps) {
  const params = new URLSearchParams({ lbs: String(lbs), fps: String(fps) });
  return fetchJson(`/api/analyze/sample?${params.toString()}`, { method: "POST" });
}

export function analyzeUpload(file, lbs, fps) {
  const formData = new FormData();
  formData.append("file", file);
  formData.append("lbs", String(lbs));
  formData.append("fps", String(fps));
  return fetchJson("/api/analyze/upload", {
    method: "POST",
    body: formData
  });
}

export function formatBytes(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

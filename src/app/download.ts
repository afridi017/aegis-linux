import type { Audit } from "./widgets";
export function download(a: Audit, format: string) {
  const esc = (v: unknown) =>
    String(v)
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;");
  const html = format === "HTML";
  const doc = html
    ? `<!doctype html><html lang="en"><meta charset="utf-8"><title>Aegis Linux audit</title><style>body{max-width:840px;margin:4% auto;font:16px/1.6 system-ui;color:#162445;background:#f5f8ff}section,header{border-radius:16px;background:white;padding:24px;margin:16px}header{background:#173980;color:white}article{padding:12px;border-left:3px solid #406aff;background:#f2f5ff}pre{white-space:pre-wrap}</style><header>AEGIS LINUX · ${esc(a.version)} · ${esc(a.timestamp)}<h1>${esc(a.profile)} audit · ${a.score ?? "—"}/100</h1>Observed risks only. Missing evidence is not a pass.<p>${["critical", "high", "medium", "low", "info"].map((k) => `${k}: ${a.modules.flatMap((m) => m.findings).filter((f) => f.severity === k).length}`).join(" · ")}</p></header><section><h2>System</h2><pre>${esc(JSON.stringify(a.host, null, 2))}</pre></section>${a.modules.map((m) => `<section><h2>${esc(m.name)} · ${m.checked} checks</h2>${m.findings.map((f) => `<article><b>${esc(f.severity)} · ${esc(f.title)}</b><p>${esc(f.evidence)} ${esc(f.risk)}</p><b>Recommendation</b> ${esc(f.action)} <p>${esc(f.verify)}</p></article>`).join("")}${m.unknown.map((u) => `<p>Unverified: ${esc(u)}</p>`).join("")}</section>`).join("")}</html>`
    : JSON.stringify(a, null, 2);
  const el = document.createElement("a");
  el.href = URL.createObjectURL(
    new Blob([doc], { type: html ? "text/html" : "application/json" }),
  );
  el.download = `aegis-${a.timestamp.slice(0, 10)}.${format.toLowerCase()}`;
  el.click();
  setTimeout(() => URL.revokeObjectURL(el.href), 5000);
}

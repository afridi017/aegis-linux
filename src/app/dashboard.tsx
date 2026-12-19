"use client";
import { useEffect, useState } from "react";
import {
  ArrowLeft,
  ArrowRight,
  Bell,
  ChevronDown,
  ChevronRight,
  Clock3,
  Download,
  FileCode2,
  FileJson,
  FileText,
  Info,
  ListFilter,
  LoaderCircle,
  Monitor,
  Moon,
  PanelLeft,
  ScanLine,
  Search,
  Sun,
  X,
  Trash2,
  Terminal,
} from "lucide-react";
import {
  Mod,
  Audit,
  meta,
  severity,
  nav,
  explanations,
  levels,
  status,
  Badge,
  ModuleName,
  date,
  findings,
  gb,
  Resources,
  Gauge,
  Breakdown,
  Details,
} from "./widgets";
import { download } from "./download";
async function request(profile: string, scope?: string[]) {
  let r = await fetch("/api/audit", {
    method: "POST",
    headers: { "x-aegis": "local", "Content-Type": "application/json" },
    body: JSON.stringify({ profile, scope }),
  });
  if (!r.ok) throw Error();
  return r.json();
}
export default function Dashboard({ initial }: { initial: Audit | null }) {
  if (!initial)
    return (
      <main>
        <section className="card">
          <h2>Local collector unavailable</h2>
          <p>Check Linux and Python 3.11+ access on the server.</p>
          <button className="primary" onClick={() => location.reload()}>
            Retry
          </button>
        </section>
      </main>
    );
  return <Workspace initial={initial} />;
}
function Workspace({ initial }: { initial: Audit }) {
  const [data, set] = useState(initial),
    [host, update] = useState(initial.host),
    [page, go] = useState(0),
    [popup, open] = useState(""),
    [detail, select] = useState<Mod | null>(null),
    [search, query] = useState(""),
    [filter, change] = useState(""),
    [level, choose] = useState(""),
    [profile, pick] = useState("standard"),
    [scope, toggle] = useState(Object.keys(meta)),
    [running, busy] = useState(false),
    [error, warn] = useState(""),
    [history, store] = useState<Audit[]>([]),
    [report, target] = useState(initial),
    [dark, theme] = useState(false),
    [collapsed, collapse] = useState(false),
    [mobile, menu] = useState(false),
    [interval, speed] = useState(5),
    [online, connect] = useState(true),
    [read, seen] = useState(false),
    [other, compare] = useState<Audit | null>(null);
  const list = findings(data),
    gaps = data.modules.flatMap((m) => m.unknown),
    rows = data.modules.filter(
      (m) =>
        meta[m.name][0].toLowerCase().includes(search.trim().toLowerCase()) &&
        (!filter || filter === levels[status(m)]),
    );
  function save(a: Audit, previous: Audit[]) {
    const all = [
      a,
      ...previous.filter((x) => x.timestamp !== a.timestamp),
    ].slice(0, 40);
    store(all);
    try {
      localStorage.setItem("aegis.audit", JSON.stringify(all));
    } catch {
      warn("Browser history could not be saved.");
    }
  }
  useEffect(() => {
    try {
      theme(localStorage.dark === "on");
      speed(Number(localStorage.interval) || 5);
      save(initial, JSON.parse(localStorage.getItem("aegis.audit") || "[]"));
    } catch {
      store([initial]);
      warn("Could not load local preferences.");
    }
  }, [initial]);
  useEffect(() => {
    let active = true;
    let id = setInterval(async () => {
      if (document.hidden) return;
      try {
        const stats = await request("metrics");
        if (active) {
          update((h) => ({ ...h, ...stats }));
          connect(true);
        }
      } catch {
        if (active) connect(false);
      }
    }, interval * 1000);
    return () => {
      active = false;
      clearInterval(id);
    };
  }, [interval]);
  useEffect(() => {
    function esc(e: KeyboardEvent) {
      if (e.key === "Escape") {
        open("");
        menu(false);
      }
    }
    window.addEventListener("keydown", esc);
    return () => window.removeEventListener("keydown", esc);
  }, []);
  function jump(n: number) {
    go(n);
    open("");
    menu(false);
    query("");
    change("");
    choose("");
    window.scrollTo(0, 0);
  }
  function mode() {
    theme(!dark);
    localStorage.dark = dark ? "off" : "on";
  }
  function exportAudit(a: Audit) {
    target(a);
    open("Export report");
  }
  async function run() {
    busy(true);
    warn("");
    try {
      let a = await request(profile, profile === "custom" ? scope : undefined);
      set(a);
      update(a.host);
      save(a, history);
      seen(false);
      jump(0);
    } catch {
      warn("Audit could not finish. Check collector availability and retry.");
    } finally {
      busy(false);
    }
  }
  function link(i: number) {
    let [label, I] = nav[i];
    return (
      <button
        title={label}
        className={page === i ? "selected" : ""}
        key={i}
        onClick={() => jump(i)}
      >
        <I />
        <span>{label}</span>
        {i === 2 && <small>{list.length}</small>}
      </button>
    );
  }
  const head = nav[page][0];
  const past = history.length > 0 && history[0].timestamp !== data.timestamp;
  return (
    <div
      className={`${dark ? "dark " : ""}${collapsed ? "mini " : ""}${mobile ? "show " : ""}app`}
    >
      {mobile && <div className="scrim" onClick={() => menu(false)} />}
      <aside>
        <button className="brand" onClick={() => jump(0)}>
          <svg viewBox="0 0 40 44" fill="none">
            <path
              fill="#3365fa"
              d="M20 1 38 8v12c0 11-9 18-18 23C11 38 2 31 2 20V8z"
            />
            <path d="m8 28 10-18h4l10 18h-6l-6-11-6 11z" fill="white" />
            <path d="m20 23 3 6-3 2-3-2z" fill="white" />
          </svg>
          <span>
            Aegis <b>Linux</b>
          </span>
        </button>
        <nav>
          <label>Workspace</label>
          {[0, 1, 2, 3, 4].map(link)}
          <label>System</label>
          {[5, 6].map(link)}
        </nav>
        <div className="bottom">
          {[7, 8].map(link)}
          <div className="machine">
            <i>
              <Terminal size={20} />
            </i>
            <div>
              <strong>Local machine</strong>
              <small>localhost</small>
            </div>
            <em />
          </div>
        </div>
      </aside>
      <div className="shell">
        <header>
          <button
            aria-label="Toggle sidebar"
            onClick={() =>
              innerWidth < 851 ? menu(true) : collapse(!collapsed)
            }
          >
            <PanelLeft />
          </button>
          <u />
          <span>Workspace</span>
          <ChevronRight size={15} />
          <b>{head}</b>
          <div className="spacer" />
          <div className={online ? "online" : "offline"}>
            <em />
            {online ? "System online" : "Disconnected"}
          </div>
          <u />
          <button title="Toggle theme" onClick={mode}>
            {dark ? <Sun /> : <Moon />}
          </button>
          <button
            title="Notifications"
            onClick={() => {
              open("Notifications");
              seen(true);
            }}
          >
            <Bell />
            {!read && <sup />}
          </button>
        </header>
        <main>
          {error && !popup && <p role="alert">{error}</p>}
          {past && (
            <button className="back" onClick={() => set(history[0])}>
              <ArrowLeft />
              Historical snapshot · Return to latest
            </button>
          )}
          <div className="title">
            <div>
              <h1>{page ? head : "Security overview"}</h1>
              {page ? (
                <p>{explanations[page]}</p>
              ) : (
                <p suppressHydrationWarning>
                  <Clock3 size={15} />
                  Last audit: {date(data.timestamp)}
                  <s /> <span>{data.profile} audit</span>
                </p>
              )}
            </div>
            {page < 5 && (
              <div className="actions">
                <button className="outline" onClick={() => exportAudit(data)}>
                  <Download />
                  Export report
                </button>
                <button className="primary" onClick={() => open("Run audit")}>
                  <ScanLine />
                  Run audit
                </button>
              </div>
            )}
          </div>
          {page === 0 && (
            <div className="cards">
              <section className="card score">
                <h3>
                  Security score
                  <button
                    title="Scoring method"
                    onClick={() => open("Security score")}
                  >
                    <Info size={16} />
                  </button>
                </h3>
                <Gauge value={data.score} />
              </section>
              <Breakdown
                list={list}
                choose={(v) => {
                  jump(2);
                  choose(v);
                }}
              />
              <Resources h={past ? data.host : host} live={online && !past} />
            </div>
          )}
          {page <= 1 && (
            <section className="card table">
              <div className="toolbar">
                <h3>
                  {page ? "Module results" : "Audit modules"}{" "}
                  <small>{data.modules.length}</small>
                </h3>
                <div className="search">
                  <Search size={16} />
                  <input
                    aria-label="Search modules"
                    placeholder="Search modules..."
                    value={search}
                    onChange={(e) => query(e.target.value)}
                  />
                </div>
                <div className="filter">
                  <ListFilter size={16} />
                  <select
                    aria-label="Filter status"
                    value={filter}
                    onChange={(e) => change(e.target.value)}
                  >
                    <option value="">All statuses</option>
                    {levels.map((s) => (
                      <option key={s}>{s}</option>
                    ))}
                  </select>
                  <ChevronDown size={14} />
                </div>
              </div>
              <div className="row labels">
                <span>Module</span>
                <span>Status</span>
                <span>Checks</span>
                <span>Findings</span>
                <span>Last audited</span>
              </div>
              {rows.map((m) => (
                <button
                  className="row"
                  key={m.name}
                  onClick={() => {
                    select(m);
                    open(meta[m.name][0]);
                  }}
                >
                  <ModuleName name={m.name} />
                  <Badge m={m} />
                  <span>{m.checked}</span>
                  <span className="count">{m.findings.length || "0"}</span>
                  <span suppressHydrationWarning>
                    {new Date(data.timestamp).toLocaleTimeString("en-US", {
                      hour: "numeric",
                      minute: "2-digit",
                      second: "2-digit",
                    })}
                  </span>
                  <ChevronRight size={17} />
                </button>
              ))}
              {!rows.length && (
                <article>
                  No matching modules.{" "}
                  <button
                    onClick={() => {
                      query("");
                      change("");
                    }}
                  >
                    Clear filters
                  </button>
                </article>
              )}
            </section>
          )}
          {page === 2 && (
            <>
              <div className="chips">
                {["", ...Object.keys(severity)].map((k) => (
                  <button
                    key={k}
                    className={level === k ? "primary" : "outline"}
                    onClick={() => choose(k)}
                  >
                    {k || "All findings"}
                  </button>
                ))}
              </div>
              {list
                .filter((f) => !level || f.severity === level)
                .map((f) => (
                  <Details f={f} key={f.id} />
                ))}
              {!list.some((f) => !level || f.severity === level) && (
                <article>No findings in this selection.</article>
              )}
            </>
          )}
          {(page === 3 || page === 4) && (
            <section className="card">
              {history.map((a) => (
                <div key={a.timestamp} className="record">
                  <i className="blue">
                    <FileText />
                  </i>
                  <div>
                    <b>
                      {a.profile} audit · {a.score ?? "—"}/100
                    </b>
                    <p suppressHydrationWarning>
                      {date(a.timestamp)} · {findings(a).length} findings
                    </p>
                  </div>
                  <div className="spacer" />
                  {page === 3 && (
                    <>
                      <button
                        className="outline"
                        onClick={() => {
                          set(a);
                          jump(0);
                        }}
                      >
                        View
                      </button>
                      <button
                        className="outline"
                        disabled={a.timestamp === data.timestamp}
                        onClick={() => {
                          compare(a);
                          open("Compare audits");
                        }}
                      >
                        Compare
                      </button>
                    </>
                  )}
                  <button className="outline" onClick={() => exportAudit(a)}>
                    <Download />
                    Export
                  </button>
                </div>
              ))}
              {!history.length && "No saved audits"}
            </section>
          )}
          {(page === 5 || page === 6) && (
            <div className="infoGrid">
              {page === 6 && <Resources h={host} live={online} />}
              <section className="card">
                <h3>{page === 5 ? "Local machine" : "Live counters"}</h3>
                {Object.entries(
                  page === 5
                    ? {
                        Distribution: host.distribution,
                        Kernel: host.kernel,
                        Architecture: host.architecture,
                        Python: host.python,
                        "Logical CPUs": host.cores,
                        Memory: gb(host.ram_bytes),
                        Storage: gb(host.disk_bytes),
                      }
                    : {
                        Processes: host.processes,
                        Uptime: Math.floor(host.uptime / 60) + " min",
                        "Load averages": host.load
                          ?.map((n) => n.toFixed(2))
                          .join(" · "),
                        Sampling: `Every ${interval}s`,
                      },
                ).map(([k, v]) => (
                  <div className="record" key={k}>
                    {k}
                    <div className="spacer" />
                    <b>{v ?? "Unavailable"}</b>
                  </div>
                ))}
              </section>
            </div>
          )}
          {page === 7 && (
            <section className="card">
              <div className="record">
                Appearance
                <div className="spacer" />
                <button className="outline" onClick={mode}>
                  {dark ? "Dark" : "Light"} · Switch
                </button>
              </div>
              <div className="record">
                Monitor interval
                <div className="spacer" />
                <select
                  value={interval}
                  onChange={(e) => {
                    speed(+e.target.value);
                    localStorage.interval = e.target.value;
                  }}
                >
                  {[2, 5, 10, 30].map((n) => (
                    <option value={n} key={n}>
                      {n} seconds
                    </option>
                  ))}
                </select>
              </div>
              <div className="record">
                Browser history
                <div className="spacer" />
                <button
                  className="outline"
                  onClick={() => open("Clear history")}
                >
                  <Trash2 />
                  Clear history
                </button>
              </div>
            </section>
          )}
          {page === 8 && (
            <article>
              <h2>Aegis Linux · v{data.version}</h2>
              <p>
                This dashboard inspects its Linux server, not the computer
                running your browser. It never changes system settings. Keep
                this interface private.
              </p>
              <h3>Audit coverage</h3>
              <p>
                Quick checks kernel settings, accounts and file permissions.
                Standard runs all eight modules. Deep includes additional
                permission paths. Custom runs your selection. Click a module to
                inspect gaps and recommendations.
              </p>
              <p>
                Passed means no concern in evaluated checks. Partial and Unknown
                indicate missing evidence. Review includes informational
                findings. Collected means inventory only.
              </p>
              <button
                className="outline"
                onClick={() => open("Security score")}
              >
                How scoring works <Info />
              </button>
              <h3>Reports and history</h3>
              <p>
                The last 40 snapshots are stored in this browser. Select a
                snapshot in Audit history to compare with another. Results can
                change when scope or permissions change.
              </p>
              <h3>Python CLI</h3>
              <p>
                Install the package from the project root in a Python 3.11+
                virtual environment with <code>python -m pip install .</code>.
                Run <code>aegis --help</code> for commands. The CLI has its own
                SQLite history and provides detailed local inventory.
              </p>
              <a
                className="primary"
                style={{
                  display: "inline-flex",
                  alignItems: "center",
                  gap: 10,
                }}
                download
                href="/aegis-linux.zip"
              >
                <Download />
                Download Python source
              </a>
            </article>
          )}
        </main>
      </div>
      {popup && (
        <div className="overlay" onClick={() => !running && open("")}>
          <div
            className="dialog"
            role="dialog"
            aria-modal="true"
            aria-label={popup}
            onClick={(e) => e.stopPropagation()}
          >
            <div className="dialogtitle">
              <h2>{popup}</h2>
              <button
                disabled={running}
                aria-label="Close"
                onClick={() => open("")}
              >
                <X size={20} />
              </button>
            </div>
            {popup === "Run audit" ? (
              <>
                <p>Select a read-only profile for the local Linux host.</p>
                {["quick", "standard", "deep", "custom"].map((k, i) => (
                  <label className="choice" key={k}>
                    <input
                      type="radio"
                      name="profile"
                      disabled={running}
                      checked={profile === k}
                      onChange={() => pick(k)}
                    />
                    <div>
                      <b>{k} audit</b>
                      <p>
                        {
                          [
                            "Kernel, users and permissions",
                            "All eight audit modules",
                            "All modules and additional system paths",
                            "Select individual modules",
                          ][i]
                        }
                      </p>
                    </div>
                  </label>
                ))}
                {profile === "custom" &&
                  Object.keys(meta).map((k) => (
                    <label className="choice" key={k}>
                      <input
                        type="checkbox"
                        checked={scope.includes(k)}
                        onChange={() =>
                          toggle(
                            scope.includes(k)
                              ? scope.filter((x) => x !== k)
                              : [...scope, k],
                          )
                        }
                      />
                      {meta[k][0]}
                    </label>
                  ))}
                {error && <p role="alert">{error}</p>}
                <button
                  className="primary full"
                  disabled={running || (profile === "custom" && !scope.length)}
                  onClick={run}
                >
                  {running ? (
                    <>
                      <LoaderCircle className="spin" />
                      Inspecting system…
                    </>
                  ) : (
                    <>
                      <ScanLine />
                      Start audit
                    </>
                  )}
                </button>
              </>
            ) : popup === "Export report" ? (
              <>
                <p>
                  {report.profile.toUpperCase()} · {date(report.timestamp)}
                </p>
                {["HTML", "JSON"].map((f, i) => (
                  <button
                    key={f}
                    className="choice"
                    onClick={() => {
                      download(report, f);
                      open("");
                    }}
                  >
                    {i ? <FileJson /> : <FileCode2 />}
                    {f} report
                    <div className="spacer" />
                    <Download />
                  </button>
                ))}
              </>
            ) : popup === "Security score" ? (
              <>
                <p>
                  Start at 100 and subtract points for each distinct observed
                  finding, with a minimum score of 0. Critical −30, high −15,
                  medium −7, low −3, informational −0.
                </p>
                <p>
                  {gaps.length} unverified observations. Unknown checks are not
                  passes. With no evaluated checks the score is withheld. A high
                  score is not a security guarantee.
                </p>
              </>
            ) : popup === "Notifications" ? (
              <>
                <p>Latest selected audit · {date(data.timestamp)}</p>
                <button className="choice" onClick={() => jump(2)}>
                  {list.length} findings to review <ArrowRight />
                </button>
                <button className="choice" onClick={() => jump(1)}>
                  {gaps.length} unverified observations <ArrowRight />
                </button>
              </>
            ) : popup === "Clear history" ? (
              <>
                <p>
                  Remove all browser snapshots except the current audit? CLI
                  history will not change.
                </p>
                <button
                  className="primary"
                  onClick={() => {
                    save(history[0] || data, []);
                    set(history[0] || data);
                    open("");
                  }}
                >
                  Confirm clear
                </button>
              </>
            ) : popup === "Compare audits" && other ? (
              <>
                <p>
                  {date(other.timestamp)} ({other.profile}) →{" "}
                  {date(data.timestamp)} ({data.profile})
                </p>
                <p>
                  Score: {other.score ?? "—"} → {data.score ?? "—"}. Changes can
                  reflect coverage, not resolution.
                </p>
                {["Newly observed", "Still observed", "No longer observed"].map(
                  (k, i) => (
                    <div key={k}>
                      <b>{k}</b>
                      <p>
                        {(i === 2 ? findings(other) : list)
                          .filter(
                            (f) =>
                              (i === 2 ? list : findings(other)).some(
                                (x) => x.id === f.id,
                              ) ===
                              (i === 1),
                          )
                          .map((f) => f.title)
                          .join(", ") || "None"}
                      </p>
                    </div>
                  ),
                )}
              </>
            ) : (
              detail && (
                <>
                  <Badge m={detail} />
                  <p>
                    {detail.checked} checks · {detail.findings.length} findings
                  </p>
                  {detail.findings.map((f) => (
                    <Details key={f.id} f={f} />
                  ))}
                  {detail.unknown.length > 0 && (
                    <>
                      <b>Unverified observations</b>
                      {detail.unknown.map((s, i) => (
                        <p key={i}>{s}</p>
                      ))}
                    </>
                  )}
                  <p>
                    For local detail, run <code>aegis audit {detail.name}</code>{" "}
                    in the installed CLI.
                  </p>
                </>
              )
            )}
          </div>
        </div>
      )}
    </div>
  );
}

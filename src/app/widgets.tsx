import {
  Activity,
  BookOpen,
  Boxes,
  BrickWall,
  CircleCheck,
  CircleDashed,
  CircleMinus,
  Cpu,
  Download,
  FileText,
  FolderLock,
  HardDrive,
  History,
  Info,
  Layers,
  LayoutDashboard,
  MemoryStick,
  Monitor,
  Settings,
  ShieldAlert,
  ShieldCheck,
  SquareTerminal,
  Users,
  TriangleAlert,
  PackageCheck,
  LucideIcon,
} from "lucide-react";
export type Finding = {
  id: string;
  title: string;
  severity: string;
  evidence: string;
  risk: string;
  action: string;
  verify: string;
  confidence: string;
  component: string;
};
export type Mod = {
  name: string;
  checked: number;
  unknown: string[];
  findings: Finding[];
};
export type Host = {
  cpu: number;
  memory: number;
  disk: number;
  ram_bytes: number;
  disk_bytes: number;
  uptime: number;
  processes: number;
  load: number[];
  distribution: string;
  kernel: string;
  architecture: string;
  python: string;
  cores: number;
};
export type Audit = {
  score: number | null;
  timestamp: string;
  profile: string;
  modules: Mod[];
  host: Host;
  version: string;
};
export const meta: Record<string, [string, LucideIcon, string]> = {
  ssh: ["SSH security", SquareTerminal, "blue"],
  firewall: ["Firewall", BrickWall, "orange"],
  users: ["Users & groups", Users, "purple"],
  permissions: ["File permissions", FolderLock, "teal"],
  services: ["Running services", Boxes, "pink"],
  kernel: ["Kernel security", Cpu, "blue"],
  updates: ["System updates", PackageCheck, "teal"],
  system: ["System intelligence", Monitor, "purple"],
};
export const severity: Record<string, string> = {
  critical: "#ef4860",
  high: "#fc8739",
  medium: "#f7bd38",
  low: "#4485fb",
  info: "#a2afc4",
};
export const nav: [string, LucideIcon][] = [
  ["Overview", LayoutDashboard],
  ["Audit modules", Layers],
  ["Findings", ShieldAlert],
  ["Audit history", History],
  ["Reports", FileText],
  ["System info", Monitor],
  ["Resource monitor", Activity],
  ["Settings", Settings],
  ["Documentation", BookOpen],
];
export const explanations = [
  "Summarize the latest inspection",
  "Inspect local configuration and security checks",
  "Review evidence and recommended defensive actions",
  "Snapshots saved in this browser",
  "Download a snapshot for offline review",
  "Local collector environment",
  "Live resource usage on the collector host",
  "Manage dashboard preferences for this browser",
  "Using the local security dashboard",
];
export const levels = ["Passed", "Review", "Partial", "Unknown", "Collected"];
export function status(m: Mod) {
  return m.findings.length
    ? 1
    : m.checked
      ? m.unknown.length
        ? 2
        : 0
      : m.name === "system"
        ? 4
        : 3;
}
export function Badge({ m }: { m: Mod }) {
  let i = status(m);
  const Icon = [
    CircleCheck,
    TriangleAlert,
    CircleDashed,
    CircleMinus,
    CircleCheck,
  ][i];
  return (
    <span className={"badge b" + i}>
      <Icon size={13} />
      {levels[i]}
    </span>
  );
}
export function ModuleName({ name }: { name: string }) {
  const [text, Icon, tone] = meta[name];
  return (
    <span className="modname">
      <i className={tone}>
        <Icon size={18} />
      </i>
      {text}
    </span>
  );
}
export const date = (s: string) =>
  new Date(s).toLocaleString("en-US", {
    month: "short",
    day: "numeric",
    year: "numeric",
    hour: "numeric",
    minute: "2-digit",
  });
export const findings = (a: Audit) => a.modules.flatMap((m) => m.findings);
export const gb = (v: number) => (v / 1073741824).toFixed(1) + " GB";
export function Resources({ h, live }: { h: Host; live: boolean }) {
  return (
    <section className="card resource">
      <h3>
        System resources
        <span className={live ? "live" : "offline"}>
          <em />
          {live ? "Live" : "Snapshot"}
        </span>
      </h3>
      {(
        [
          ["CPU", Cpu, h.cpu, "#386bfa"],
          ["Memory", MemoryStick, h.memory, "#9160ef"],
          ["Disk", HardDrive, h.disk, "#11b4a4"],
        ] as [string, LucideIcon, number, string][]
      ).map(([label, I, n, c]) => (
        <div className="meter" key={label}>
          <div>
            <I size={17} />
            {label}
            <strong>{n ?? "—"}%</strong>
          </div>
          <div className="track">
            <span style={{ background: c, width: `${n || 0}%` }} />
          </div>
        </div>
      ))}
    </section>
  );
}
export function Gauge({ value }: { value: number | null }) {
  return (
    <div className="gauge">
      <svg viewBox="0 0 220 134" aria-hidden>
        <path d="M 16 110 A 94 94 0 0 1 204 110" stroke="var(--track)" />
        <path
          d="M 16 110 A 94 94 0 0 1 204 110"
          stroke="#3569fa"
          pathLength="100"
          strokeDasharray={`${value || 0} 100`}
        />
        {Array.from({ length: 41 }, (_, i) => (
          <line
            key={i}
            x1="32"
            x2={i % 5 ? 35 : 38}
            y1="110"
            y2="110"
            transform={`rotate(${i * 4.5} 110 110)`}
            stroke="var(--line)"
            strokeWidth="1.6"
          />
        ))}
      </svg>
      <div>
        <b>{value ?? "—"}</b>
        <small>/ 100</small>
        <span
          className={
            "badge " + (value === null ? "b3" : value >= 80 ? "b0" : "b1")
          }
        >
          {value !== null && value >= 80 ? (
            <ShieldCheck size={14} />
          ) : (
            <Info size={14} />
          )}
          {value === null
            ? "Unscored"
            : value >= 90
              ? "Strong"
              : value >= 80
                ? "Good"
                : value >= 60
                  ? "Fair"
                  : "At risk"}
        </span>
      </div>
    </div>
  );
}
export function Breakdown({
  list,
  choose,
}: {
  list: Finding[];
  choose: (s: string) => void;
}) {
  let offset = 0;
  return (
    <section className="card breakdown">
      <h3>Findings by severity</h3>
      <div className="break">
        <div className="ring">
          <svg viewBox="0 0 120 120">
            <circle cx="60" cy="60" r="51" stroke="var(--track)" />
            {Object.entries(severity).map(([key, c]) => {
              let v =
                (100 * list.filter((f) => f.severity === key).length) /
                  list.length || 0;
              let start = offset;
              offset += v;
              return v ? (
                <circle
                  key={key}
                  pathLength="100"
                  cx="60"
                  cy="60"
                  r="51"
                  stroke={c}
                  strokeDasharray={`${v === 100 ? v : Math.max(0, v - 0.7)} 100`}
                  strokeDashoffset={-start}
                />
              ) : null;
            })}
          </svg>
          <div>
            <b>{list.length}</b>Total
          </div>
        </div>
        <div className="legend">
          {Object.entries(severity).map(([k, c]) => (
            <button key={k} onClick={() => choose(k)}>
              <em style={{ background: c }} />
              {k}
              <strong>{list.filter((f) => f.severity === k).length}</strong>
            </button>
          ))}
        </div>
      </div>
    </section>
  );
}
export function Details({ f }: { f: Finding }) {
  return (
    <article>
      <span className="severity">
        <em style={{ background: severity[f.severity] }} />
        {f.severity} · {meta[f.component][0]}
      </span>
      <h3>{f.title}</h3>
      <p>{f.evidence}</p>
      <b>Why it matters</b>
      <p>{f.risk}</p>
      <b>Recommended action</b>
      <p>{f.action}</p>
      <b>Manual verification</b>
      <p>{f.verify}</p>
      <small>
        Confidence: {f.confidence} · May require administrator access
      </small>
    </article>
  );
}

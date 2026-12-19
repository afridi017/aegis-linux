import { execFile } from "node:child_process";
import { promisify } from "node:util";
const execute = promisify(execFile);
export const modules = [
  "ssh",
  "firewall",
  "users",
  "permissions",
  "services",
  "kernel",
  "updates",
  "system",
];
const pending = new Map<string, Promise<any>>();
export async function collect(profile: string, scope: string[] = modules) {
  if (
    !["standard", "quick", "deep", "custom", "metrics"].includes(profile) ||
    !Array.isArray(scope) ||
    !scope.length ||
    scope.length > 8 ||
    scope.some((n) => !modules.includes(n))
  )
    throw Error("Invalid profile");
  const args = [
    "-s",
    "-B",
    "-m",
    "aegis.web",
    profile,
    ...modules.filter((n) => scope.includes(n)),
  ];
  const key = args.join(":");
  if (!pending.has(key)) {
    if (pending.size >= 3) throw Error("Busy");
    pending.set(
      key,
      execute("/usr/bin/python3", args, {
        timeout: 25000,
        maxBuffer: 512 * 1024,
        env: {
          NODE_ENV: process.env.NODE_ENV,
          PATH: "/usr/bin:/bin",
          LANG: "C.UTF-8",
        },
      })
        .then(({ stdout }) => JSON.parse(stdout))
        .finally(() => pending.delete(key)),
    );
  }
  return pending.get(key)!;
}

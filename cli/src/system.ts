import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";

export const DEFAULT_API = "http://localhost:8000";

/** Runs a program and reports whether it succeeded. Output is discarded. */
export type Probe = (command: string, args: string[]) => boolean;

export const probe: Probe = (command, args) =>
  spawnSync(command, args, { stdio: "ignore", shell: false }).status === 0;

export const dockerRunning = (run: Probe = probe): boolean => run("docker", ["info"]);

const isZerra = (folder: string): boolean =>
  existsSync(join(folder, "compose.yaml")) && existsSync(join(folder, "agent", "api.py"));

/**
 * Finds the Zerra installation. Another project's compose.yaml is never used.
 * Order: ZERRA_DIR, this folder and its parents, then ~/.zerra.
 */
export function findInstallation(
  start = process.cwd(),
  env: NodeJS.ProcessEnv = process.env,
  home = homedir(),
): string | undefined {
  const candidates = env.ZERRA_DIR ? [resolve(env.ZERRA_DIR)] : [];
  for (let folder = resolve(start); ; folder = dirname(folder)) {
    candidates.push(folder);
    if (folder === dirname(folder)) break;
  }
  return [...candidates, join(home, ".zerra")].find(isZerra);
}

export interface ScanOptions {
  branch?: string;
  mode: string;
  format: string;
  failOn: string;
  ignore: boolean;
  offline?: boolean;
  docker: boolean;
}

export interface Invocation {
  command: string;
  args: string[];
  /** Folder to run in. */
  cwd: string;
}

/** Builds the command that scans a local folder or an https:// repository. */
export function scanInvocation(
  target: string,
  options: ScanOptions,
  installation: string,
  python = process.platform === "win32" ? "python" : "python3",
): Invocation {
  const remote = target.startsWith("https://");
  const local = remote ? target : resolve(target);
  const flags = ["--mode", options.mode, "--format", options.format, "--fail-on", options.failOn];
  if (options.branch) flags.push("--branch", options.branch);
  if (!options.ignore) flags.push("--no-ignore");
  if (options.offline) flags.push("--offline");

  if (!options.docker) {
    return { command: python, args: ["-m", "agent", "scan", local, ...flags], cwd: installation };
  }
  // The container only sees the folder being scanned, and cannot change it.
  const mount = remote ? [] : ["--volume", `${local}:/scan:ro`];
  return {
    command: "docker",
    args: [
      "compose", "--file", join(installation, "compose.yaml"), "run", "--rm", "--no-deps", "-T", ...mount,
      "inference", "python", "-m", "agent", "scan", remote ? target : "/scan", ...flags,
    ],
    cwd: installation,
  };
}

/** Collects typed or pasted characters until Enter. Returns undefined on Ctrl+C. */
export function readHidden(input: AsyncIterable<Buffer | string>): Promise<string | undefined> {
  return (async () => {
    let value = "";
    for await (const chunk of input) {
      for (const character of chunk.toString()) {
        if (character === "\r" || character === "\n") return value;
        if (character === "\u0003") return undefined;
        if (character === "\u007f" || character === "\b") value = value.slice(0, -1);
        else value += character;
      }
    }
    return value;
  })();
}

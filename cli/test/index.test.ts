import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { dockerRunning, findInstallation, readHidden, scanInvocation, type ScanOptions } from "../src/system.js";

const temporary = () => mkdtempSync(join(tmpdir(), "zerra-cli-"));

function install(folder: string): string {
  mkdirSync(join(folder, "agent"), { recursive: true });
  writeFileSync(join(folder, "agent", "api.py"), "");
  writeFileSync(join(folder, "compose.yaml"), "");
  return folder;
}

const options: ScanOptions = { mode: "standard", format: "table", failOn: "none", ignore: true, docker: true };

describe("findInstallation", () => {
  it("looks in parent folders, then in the home folder", () => {
    const root = install(temporary());
    mkdirSync(join(root, "a", "b"), { recursive: true });
    expect(findInstallation(join(root, "a", "b"), {}, temporary())).toBe(root);

    const home = temporary();
    install(join(home, ".zerra"));
    expect(findInstallation(temporary(), {}, home)).toBe(join(home, ".zerra"));
  });

  it("does not use another project's compose file", () => {
    const other = temporary();
    writeFileSync(join(other, "compose.yaml"), "");
    expect(findInstallation(other, {}, temporary())).toBeUndefined();
  });

  it("prefers ZERRA_DIR", () => {
    const chosen = install(temporary());
    expect(findInstallation(install(temporary()), { ZERRA_DIR: chosen }, temporary())).toBe(chosen);
  });
});

describe("scanInvocation", () => {
  it("mounts a local folder read-only", () => {
    const { command, args } = scanInvocation("project", { ...options, format: "sarif", failOn: "high" }, "/zerra");
    expect(command).toBe("docker");
    expect(args).toContain(`${resolve("project")}:/scan:ro`);
    expect(args.join(" ")).toContain("agent scan /scan --mode standard --format sarif --fail-on high");
  });

  it("passes a repository URL without a mount", () => {
    const { args } = scanInvocation("https://github.com/o/r", { ...options, branch: "dev", ignore: false }, "/zerra");
    expect(args).not.toContain("--volume");
    expect(args.join(" ")).toMatch(/scan https:\/\/github\.com\/o\/r .*--branch dev --no-ignore$/);
  });

  it("can use Python directly", () => {
    const { command, args, cwd } = scanInvocation(".", { ...options, docker: false, offline: true }, "/zerra", "python3");
    expect([command, cwd]).toEqual(["python3", "/zerra"]);
    expect(args.slice(0, 4)).toEqual(["-m", "agent", "scan", resolve(".")]);
    expect(args).toContain("--offline");
  });
});

describe("readHidden", () => {
  const typed = async function* (...chunks: string[]) { yield* chunks; };

  it("accepts a paste that includes Enter", async () => {
    expect(await readHidden(typed("token-123\r"))).toBe("token-123");
  });
  it("handles backspace and Ctrl+C", async () => {
    expect(await readHidden(typed("a", "x", "\u007f", "b", "\n"))).toBe("ab");
    expect(await readHidden(typed("a", "\u0003"))).toBeUndefined();
  });
});

describe("command line", () => {
  const cli = (...args: string[]) =>
    spawnSync(process.execPath, [join(import.meta.dirname, "../dist/index.js"), ...args], { encoding: "utf8" });

  it.each(["-v", "--version"])("prints the version for %s", (flag) => {
    expect(cli(flag).stdout.trim()).toMatch(/^\d+\.\d+\.\d+/);
  });
  it("rejects an unknown format", () => {
    const result = cli("scan", "--format", "xml");
    expect(result.status).not.toBe(0);
    expect(result.stderr).toContain("Allowed choices");
  });
  it("reports whether Docker answers", () => {
    expect(dockerRunning(() => true)).toBe(true);
    expect(dockerRunning(() => false)).toBe(false);
  });
});

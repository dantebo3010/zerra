#!/usr/bin/env node
import { spawnSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { Command, Option } from "commander";
import { DEFAULT_API, dockerRunning, findInstallation, probe, readHidden, scanInvocation, type ScanOptions } from "./system.js";

const { version } = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")) as { version: string };

/** An expected problem. Shown without a stack trace. */
class CliError extends Error {}

const say = (message: string): void => console.error(message);

function installation(): string {
  const found = findInstallation();
  if (!found) {
    throw new CliError(
      "Zerra is not installed here. Run this inside a clone of https://github.com/sjsreehari/zerra, or set ZERRA_DIR to one.",
    );
  }
  return found;
}

function requireDocker(): void {
  if (!dockerRunning()) throw new CliError("Docker is not running. Start Docker Desktop and try again.");
}

/** Runs docker compose for the installation and returns its exit code. */
function compose(args: string[], env: NodeJS.ProcessEnv = {}): number {
  const folder = installation();
  requireDocker();
  const result = spawnSync("docker", ["compose", "--file", join(folder, "compose.yaml"), ...args], {
    stdio: "inherit", cwd: folder, env: { ...process.env, ...env },
  });
  return result.status ?? 1;
}

function openBrowser(url: string): void {
  const [command, args] =
    process.platform === "win32" ? ["rundll32", ["url.dll,FileProtocolHandler", url]] as const
    : process.platform === "darwin" ? ["open", [url]] as const
    : ["xdg-open", [url]] as const;
  if (!probe(command, [...args])) say(`Open ${url} in your browser.`);
}

async function api(base: string, path: string, method = "GET", body?: unknown): Promise<unknown> {
  let response: Response;
  try {
    response = await fetch(`${base}${path}`, {
      method,
      headers: { "Content-Type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: AbortSignal.timeout(15_000),
    });
  } catch {
    throw new CliError(`Zerra did not answer at ${base}. Start it with "zerra init".`);
  }
  if (!response.ok) throw new CliError(`Zerra answered with HTTP ${response.status}: ${await response.text()}`);
  return response.json();
}

async function askHidden(prompt: string): Promise<string> {
  process.stderr.write(prompt);
  process.stdin.setRawMode?.(true);
  const value = await readHidden(process.stdin);
  process.stdin.setRawMode?.(false);
  process.stdin.pause();
  process.stderr.write("\n");
  if (value === undefined) throw new CliError("Cancelled.");
  if (!value) throw new CliError("Nothing was entered.");
  return value;
}

const program = new Command("zerra")
  .description("Find and fix security problems without sending your code anywhere")
  .version(version, "-v, --version", "show the version");

program
  .command("init")
  .description("start Zerra and open the dashboard")
  .option("--port <port>", "dashboard port", "3000")
  .option("--no-open", "do not open a browser")
  .action((options: { port: string; open: boolean }) => {
    const status = compose(["up", "--detach", "--build", "--wait", "--remove-orphans"], { ZERRA_DASHBOARD_PORT: options.port });
    if (status !== 0) throw new CliError('Zerra did not start. Run "zerra logs" to see why.');
    const url = `http://localhost:${options.port}/dashboard`;
    say(`Zerra is running at ${url}`);
    if (options.open) openBrowser(url);
  });

program
  .command("scan [target]")
  .description("scan a folder or an https:// repository")
  .option("-b, --branch <branch>", "branch or tag of a repository")
  .addOption(new Option("-m, --mode <mode>", "how thorough to be").choices(["quick", "standard", "deep"]).default("standard"))
  .addOption(new Option("-f, --format <format>", "output format").choices(["table", "json", "sarif", "cyclonedx"]).default("table"))
  .option("-o, --output <file>", "write to a file instead of the terminal")
  .addOption(new Option("--fail-on <severity>", "exit with code 1 at this severity or worse")
    .choices(["critical", "high", "medium", "low", "none"]).default("none"))
  .option("--no-ignore", "also scan paths listed in .zerraignore")
  .option("--offline", "skip the online dependency check")
  .option("--no-docker", "use the Python on this machine instead of Docker")
  .action((target: string | undefined, options: ScanOptions & { output?: string }) => {
    const folder = installation();
    if (options.docker) requireDocker();
    const { command, args, cwd } = scanInvocation(target ?? ".", options, folder);
    const result = spawnSync(command, args, {
      cwd, encoding: "utf8", maxBuffer: 256 * 1024 * 1024, stdio: ["ignore", options.output ? "pipe" : "inherit", "inherit"],
    });
    if (result.error) throw new CliError(`Could not run ${command}: ${result.error.message}`);
    // 0 is clean and 1 means findings. Anything else is a failed scan.
    if (options.output && (result.status === 0 || result.status === 1)) {
      writeFileSync(options.output, result.stdout);
      say(`Wrote ${options.output}`);
    }
    process.exitCode = result.status ?? 2;
  });

const vault = program.command("vault").description("manage stored credentials");
const withApi = (command: Command): Command => command.option("--api <url>", "address of the Zerra API", DEFAULT_API);

withApi(vault.command("list").description("list credential names, never values")).action(async (options: { api: string }) => {
  const { keys } = await api(options.api, "/v1/vault/keys") as { keys: string[] };
  console.log(keys.length ? keys.join("\n") : "The vault is empty.");
});
withApi(vault.command("set <key>").description("store a credential")).action(async (key: string, options: { api: string }) => {
  await api(options.api, "/v1/vault/set", "POST", { key, value: await askHidden(`Value for ${key} (hidden): `) });
  say(`Stored ${key}`);
});
withApi(vault.command("delete <key>").description("delete a credential")).action(async (key: string, options: { api: string }) => {
  await api(options.api, `/v1/vault/keys/${encodeURIComponent(key)}`, "DELETE");
  say(`Deleted ${key}`);
});
withApi(vault.command("github-token <repo-url>").description("store the GitHub token for a repository"))
  .action(async (repository: string, options: { api: string }) => {
    const token = await askHidden(`GitHub token for ${repository} (hidden): `);
    await api(options.api, "/v1/vault/github-token", "POST", { repo_url: repository, token });
    say(`Stored the token for ${repository}`);
  });

program.command("doctor").description("check that everything Zerra needs is ready").action(async () => {
  const answers = await fetch(`${DEFAULT_API}/health`, { signal: AbortSignal.timeout(2000) }).then((r) => r.ok, () => false);
  const checks: [string, boolean, string][] = [
    ["Zerra is installed", findInstallation() !== undefined, "Clone https://github.com/sjsreehari/zerra"],
    ["Docker is running", dockerRunning(), "Start Docker Desktop, or scan with --no-docker"],
    ["Docker Compose is available", probe("docker", ["compose", "version"]), "Update Docker"],
    ["Git is installed", probe("git", ["--version"]), "https://git-scm.com/downloads"],
    ["Zerra is running", answers, 'Run "zerra init"'],
  ];
  for (const [name, passed, hint] of checks) console.log(passed ? `✓ ${name}` : `✗ ${name}. ${hint}`);
  if (checks.some(([, passed]) => !passed)) process.exitCode = 1;
});

program.command("logs [service]").description("follow the logs").action((service?: string) => {
  process.exitCode = compose(["logs", "--follow", "--tail", "50", ...(service ? [service] : [])]);
});
program.command("stop").description("stop Zerra and keep its data").action(() => {
  process.exitCode = compose(["stop"]);
});
program.command("update").description("get the latest version and restart").action(() => {
  if (!probe("git", ["-C", installation(), "pull", "--ff-only"])) {
    throw new CliError("Could not update. Check for local changes in the Zerra folder.");
  }
  process.exitCode = compose(["up", "--detach", "--build", "--wait", "--remove-orphans"]);
});

program.parseAsync().catch((error: unknown) => {
  say(error instanceof CliError ? error.message : String((error as Error)?.stack ?? error));
  process.exitCode = 2;
});

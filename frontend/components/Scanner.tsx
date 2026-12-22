"use client";

import { useState, type FormEvent } from "react";
import { api, useAction } from "@/lib/api";
import { applyFix, plural, repoName } from "@/lib/format";
import type { DemoScan, Finding } from "@/lib/types";
import { Eclipse } from "./Eclipse";
import { FindingDetails } from "./FindingDetails";
import { ErrorNote, SeverityCounts } from "./ui";

const SAMPLES: Record<string, string> = {
  "orders.py": `import sqlite3
import subprocess
import hashlib

from flask import Flask, request

app = Flask(__name__)


@app.get("/orders")
def orders():
    db = sqlite3.connect("shop.db")
    customer = request.args.get("customer")
    query = f"SELECT * FROM orders WHERE customer = '{customer}'"
    return {"orders": db.execute(query).fetchall()}


@app.get("/invoice")
def invoice():
    number = request.args.get("number")
    subprocess.run("make-invoice " + number, shell=True)
    return {"id": hashlib.md5(number.encode()).hexdigest()}


app.run(debug=True)
`,
  "search.js": `const express = require("express");
const { exec } = require("child_process");

const app = express();

app.get("/ping", (req, res) => {
  exec("ping -c 1 " + req.query.host, (error, output) => res.send(output));
});

function showResults(term) {
  document.getElementById("results").innerHTML = "Results for " + term;
}

const sessionId = Math.random().toString(36);
`,
  Dockerfile: `FROM python:latest
ENV DATABASE_PASSWORD=correct-horse-battery
COPY . /app
RUN curl https://example.com/setup.sh | sh
CMD ["python", "/app/main.py"]
`,
  "package.json": `{
  "name": "shop",
  "dependencies": {
    "lodash": "4.17.15",
    "minimist": "1.2.0"
  }
}
`,
};

type Mode = "code" | "repository";

export function Scanner() {
  const [mode, setMode] = useState<Mode>("code");
  const [filename, setFilename] = useState("orders.py");
  const [code, setCode] = useState(SAMPLES["orders.py"]);
  const [repository, setRepository] = useState("");
  const [scan, setScan] = useState<DemoScan>();
  const [openFinding, setOpenFinding] = useState<string>();
  const { busy, error, run } = useAction();

  async function start(body: object) {
    const result = await run("scan", () => api<DemoScan>("/v1/demo/scan", "POST", body));
    setScan(result);
    setOpenFinding(result?.findings[0]?.id);
  }

  function submit(event: FormEvent) {
    event.preventDefault();
    void start(mode === "code" ? { code, filename } : { repository });
  }

  function chooseSample(name: string) {
    setFilename(name);
    setCode(SAMPLES[name]);
    setScan(undefined);
  }

  function fix(finding: Finding) {
    const fixed = finding.fix_suggestion && applyFix(code, finding.fix_suggestion);
    if (!fixed) return;
    setCode(fixed);
    void start({ code: fixed, filename });
  }

  const flagged = new Set(mode === "code" ? scan?.findings.map((finding) => finding.line_start) : []);
  const lines = code.split("\n").length;

  return (
    <section
      id="try"
      aria-label="Try the scanner"
      className="scroll-mt-6 rounded-3xl border-2 border-ink bg-white shadow-[10px_10px_0_var(--color-coral)]"
    >
      <form onSubmit={submit} className="grid lg:grid-cols-2">
        <div className="flex min-w-0 flex-col border-b-2 border-ink lg:border-r-2 lg:border-b-0">
          <div className="flex flex-wrap items-center gap-2 border-b border-line p-3">
            {(["code", "repository"] as const).map((value) => (
              <button
                key={value}
                type="button"
                aria-pressed={mode === value}
                onClick={() => {
                  setMode(value);
                  setScan(undefined);
                }}
                className="rounded-lg px-3 py-2 text-sm font-semibold hover:bg-paper aria-pressed:bg-ink aria-pressed:text-white"
              >
                {value === "code" ? "Paste code" : "GitHub repository"}
              </button>
            ))}
            {mode === "code" && (
              <label className="ml-auto flex items-center gap-2 text-sm">
                <span className="text-soft">Example</span>
                <select
                  className="field w-auto"
                  value={filename in SAMPLES ? filename : ""}
                  onChange={(event) => chooseSample(event.target.value)}
                >
                  {!(filename in SAMPLES) && <option value="">Your code</option>}
                  {Object.keys(SAMPLES).map((name) => (
                    <option key={name}>{name}</option>
                  ))}
                </select>
              </label>
            )}
          </div>

          {mode === "code" ? (
            <>
              <div className="flex h-96 grow overflow-y-auto font-code text-[13px] leading-6">
                <ol aria-hidden className="h-max shrink-0 py-3 text-right text-soft select-none">
                  {Array.from({ length: lines }, (_, index) => (
                    <li key={index} className={`px-3 ${flagged.has(index + 1) ? "bg-coral font-bold text-ink" : ""}`}>
                      {index + 1}
                    </li>
                  ))}
                </ol>
                <textarea
                  aria-label="Code to scan"
                  className="h-max min-h-full grow resize-none overflow-x-auto overflow-y-hidden py-3 pr-3 whitespace-pre outline-offset-[-3px]"
                  rows={lines}
                  wrap="off"
                  spellCheck={false}
                  value={code}
                  maxLength={100_000}
                  onChange={(event) => {
                    setCode(event.target.value);
                    setScan(undefined);
                  }}
                />
              </div>
              <div className="flex flex-wrap items-end gap-3 border-t border-line p-3">
                <label className="min-w-40 grow text-sm">
                  <span className="mb-1 block text-soft">File name (sets the language)</span>
                  <input
                    className="field"
                    value={filename}
                    required
                    onChange={(event) => setFilename(event.target.value)}
                  />
                </label>
                <button className="button button-primary" disabled={!!busy || !code.trim()}>
                  Scan code
                </button>
              </div>
            </>
          ) : (
            <div className="grow space-y-4 p-6">
              <label className="block text-sm">
                <span className="mb-1 block font-semibold">Public repository</span>
                <input
                  className="field"
                  placeholder="https://github.com/owner/name"
                  value={repository}
                  required
                  onChange={(event) => setRepository(event.target.value)}
                />
              </label>
              <button className="button button-primary" disabled={!!busy}>
                Scan repository
              </button>
              <p className="max-w-[48ch] text-sm leading-relaxed text-soft">
                Zerra downloads the default branch, scans it and deletes it. Repositories up to 25 MB work here.
              </p>
              <button
                type="button"
                className="text-sm font-semibold underline"
                onClick={() => setRepository("https://github.com/pallets/itsdangerous")}
              >
                Use an example repository
              </button>
            </div>
          )}
        </div>

        <div className="flex min-h-80 min-w-0 flex-col lg:max-h-[37rem]" aria-live="polite" aria-busy={!!busy}>
          {error ? (
            <div className="p-6">
              <ErrorNote>{error}</ErrorNote>
            </div>
          ) : scan && !busy ? (
            <>
              <div className="flex items-center gap-5 border-b border-line p-5">
                <Eclipse grade={scan.security_score} className="size-24 shrink-0" />
                <div className="min-w-0 space-y-2">
                  <h2 className="heading text-xl break-words">
                    {scan.total_findings === 0
                      ? "No problems found"
                      : `${plural(scan.total_findings, "problem")} in ${repoName(scan.repo_url)}`}
                  </h2>
                  <SeverityCounts counts={scan.counts} />
                  <p className="text-[13px] text-soft">
                    {plural(scan.files_scanned, "file")} and {plural(scan.dependency_count, "dependency", "dependencies")}{" "}
                    checked in {scan.duration_seconds.toFixed(1)} s.{" "}
                    {scan.policy.passed ? "This would pass the default policy." : "The default policy would block this."}
                  </p>
                  {scan.warnings.map((warning) => (
                    <p key={warning} className="text-[13px] font-medium">
                      {warning}
                    </p>
                  ))}
                </div>
              </div>
              <div className="overflow-y-auto">
                {scan.findings.map((finding) => (
                  <FindingDetails
                    key={finding.id}
                    finding={finding}
                    open={finding.id === openFinding}
                    onToggle={(open) => {
                      if (open) setOpenFinding(finding.id);
                      else if (finding.id === openFinding) setOpenFinding(undefined);
                    }}
                  >
                    {mode === "code" && finding.fix_suggestion && applyFix(code, finding.fix_suggestion) && (
                      <button type="button" className="button button-sun" onClick={() => fix(finding)}>
                        Apply fix and scan again
                      </button>
                    )}
                  </FindingDetails>
                ))}
                {scan.total_findings > scan.findings.length && (
                  <p className="p-4 text-sm text-soft">
                    Showing the first {scan.findings.length}. Install Zerra to see them all.
                  </p>
                )}
              </div>
            </>
          ) : (
            <div className="grid grow place-items-center p-8 text-center">
              <div>
                <Eclipse busy={!!busy} className="mx-auto size-32" />
                <p className="heading mt-6 text-lg">{busy ? "Scanning" : "Results appear here"}</p>
                <p className="mx-auto mt-1 max-w-[36ch] text-sm text-soft">
                  {busy
                    ? "Checking code, secrets, dependencies and settings."
                    : "The example has real problems in it. Scan it, or paste your own code. Nothing is stored."}
                </p>
              </div>
            </div>
          )}
        </div>
      </form>
    </section>
  );
}

import Link from "next/link";
import type { ReactNode } from "react";
import { Logo } from "@/components/Eclipse";
import { Scanner } from "@/components/Scanner";
import { Command } from "@/components/ui";
import { GITHUB } from "@/lib/format";
import { HOSTED } from "@/lib/hosted";

const CHECKS = [
  ["Code", "SQL and command injection, cross-site scripting, unsafe deserialisation and weak cryptography", "Python, JavaScript, TypeScript, Go, Java, PHP and Rust"],
  ["Secrets", "API keys, tokens, private keys and passwords, with their values hidden in every report", "Any text file"],
  ["Dependencies", "Packages with published vulnerabilities, matched against the OSV database", "npm, PyPI, Go, Maven, Composer, Cargo and RubyGems"],
  ["Settings", "Containers that run as root, exposed services and workflows that outsiders can control", "Dockerfile, Compose, Kubernetes, Terraform and GitHub Actions"],
];

const STEPS = [
  ["You push or open a pull request", "GitHub tells your copy of Zerra, which checks the signature and queues a scan."],
  ["Zerra scans the change", "It comments on the lines you touched and sets a pass or fail status from your policy file."],
  ["It writes the fix", "Safe fixes go on their own branch. With Docker, your project's tests run first in a container that has no network access."],
  ["You review and merge", "Each fix arrives as a normal pull request. Zerra never merges anything itself."],
];

function Section({ id, title, children }: { id?: string; title: string; children: ReactNode }) {
  return (
    <section id={id} className="scroll-mt-10">
      <h2 className="display max-w-[18ch] text-4xl sm:text-5xl">{title}</h2>
      <div className="mt-8">{children}</div>
    </section>
  );
}

export default function HomePage() {
  return (
    <div className="mx-auto max-w-7xl px-5 sm:px-8">
      <header className="flex flex-wrap items-center justify-between gap-x-6 gap-y-3 py-6">
        <Link href="/" aria-label="Zerra home">
          <Logo />
        </Link>
        <nav aria-label="Main" className="flex flex-wrap items-center gap-x-6 gap-y-2 text-sm font-semibold">
          <a className="hidden hover:underline sm:inline" href="#checks">
            What it checks
          </a>
          <a className="hidden hover:underline sm:inline" href="#install">
            Install
          </a>
          <Link className="hover:underline" href="/dashboard">
            Dashboard
          </Link>
          <a className="button button-sun" href={GITHUB}>
            GitHub
          </a>
        </nav>
      </header>

      <main className="space-y-24 pt-8 pb-24 sm:space-y-32 sm:pt-12">
        <div>
          <div className="mb-12 space-y-6">
            <h1 className="display max-w-[13em] text-[clamp(2.75rem,7.4vw,6rem)]">Security that checks every commit</h1>
            <p className="max-w-[62ch] text-lg leading-relaxed text-soft">
              Zerra finds security problems in your code and opens pull requests that fix them. It is open source and runs
              on your own machine.
              {HOSTED && " The scanner below is the real one. Try it."}
            </p>
          </div>
          {HOSTED ? (
            <Scanner />
          ) : (
            <Link href="/dashboard/repositories" className="button button-primary">
              Scan a repository
            </Link>
          )}
        </div>

        <Section id="checks" title="Four checks in one scan">
          <div className="overflow-x-auto border-y-2 border-ink">
            <table className="w-full min-w-160 text-left leading-relaxed">
              <thead className="sr-only">
                <tr>
                  <th>Check</th>
                  <th>What it finds</th>
                  <th>Where it looks</th>
                </tr>
              </thead>
              <tbody>
                {CHECKS.map(([name, finds, where]) => (
                  <tr key={name} className="border-b border-line align-top last:border-b-0">
                    <th scope="row" className="heading py-6 pr-6 text-2xl">
                      {name}
                    </th>
                    <td className="max-w-[44ch] py-6 pr-8">{finds}</td>
                    <td className="max-w-[32ch] py-6 text-soft">{where}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Section>

        <Section title="From push to pull request">
          <ol className="grid gap-x-8 gap-y-8 sm:grid-cols-2 lg:grid-cols-4">
            {STEPS.map(([title, text], index) => (
              <li key={title} className="border-t-2 border-ink pt-4">
                <span className="display text-3xl text-coral" aria-hidden>
                  {index + 1}
                </span>
                <h3 className="heading mt-3 text-lg">{title}</h3>
                <p className="mt-2 leading-relaxed text-soft">{text}</p>
              </li>
            ))}
          </ol>
        </Section>

        <Section id="install" title="Run it yourself">
          <div className="grid gap-10 lg:grid-cols-2">
            <div className="min-w-0">
              <h3 className="heading text-xl">Scan a folder now</h3>
              <p className="mt-2 mb-4 max-w-[56ch] leading-relaxed text-soft">
                You need Python 3.11 or later. In CI, add --fail-on high to fail the build when a problem is serious.
              </p>
              <Command>{"pip install git+https://github.com/sjsreehari/zerra\nzerra-agent scan ."}</Command>
            </div>
            <div className="min-w-0">
              <h3 className="heading text-xl">Watch your repositories</h3>
              <p className="mt-2 mb-4 max-w-[56ch] leading-relaxed text-soft">
                With Docker you get the dashboard, webhooks and fix pull requests at http://localhost:3000.
              </p>
              <Command>{"git clone https://github.com/sjsreehari/zerra\ncd zerra\ndocker compose up --build"}</Command>
            </div>
          </div>
          <p className="mt-10 max-w-[68ch] leading-relaxed text-soft">
            Your code stays on your machine. Zerra sends package names and versions to OSV, and talks to GitHub when you
            connect it. AI fixes are off until you add a provider, and Ollama keeps those local too.
          </p>
        </Section>
      </main>

      <footer className="flex flex-wrap items-center justify-between gap-4 border-t-2 border-ink py-8 text-sm">
        <p>Zerra is free software under the Apache 2.0 licence.</p>
        <nav aria-label="Project" className="flex flex-wrap gap-6 font-semibold">
          <a className="hover:underline" href={`${GITHUB}#readme`}>
            Documentation
          </a>
          <a className="hover:underline" href={`${GITHUB}/issues`}>
            Issues
          </a>
          <a className="hover:underline" href={`${GITHUB}/blob/main/CONTRIBUTING.md`}>
            Contribute
          </a>
        </nav>
      </footer>
    </div>
  );
}

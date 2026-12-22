"use client";

import { useState, type FormEvent, type ReactNode } from "react";
import { ErrorNote, Loaded, PageHeader, SelfHostedOnly } from "@/components/ui";
import { api, useAction, useApi } from "@/lib/api";
import { GITHUB } from "@/lib/format";

function Section({ title, text, children }: { title: string; text: string; children: ReactNode }) {
  return (
    <section className="grid gap-4 border-t border-line py-8 first:border-t-0 first:pt-0 md:grid-cols-[16rem_1fr] md:gap-10">
      <div>
        <h2 className="heading text-lg">{title}</h2>
        <p className="mt-1 text-sm leading-relaxed text-soft">{text}</p>
      </div>
      <div className="min-w-0 space-y-4 text-sm">{children}</div>
    </section>
  );
}

function Vault() {
  const vault = useApi<{ keys: string[] }>("/v1/vault/keys");
  const { busy, error, run } = useAction();

  async function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const { token } = Object.fromEntries(new FormData(form));
    if (await run("save", () => api("/v1/vault/set", "POST", { key: "GITHUB_TOKEN", value: token }))) form.reset();
    vault.reload();
  }

  async function remove(key: string) {
    if (!window.confirm(`Delete ${key}? It cannot be recovered.`)) return;
    await run(key, () => api(`/v1/vault/keys/${encodeURIComponent(key)}`, "DELETE"));
    vault.reload();
  }

  return (
    <>
      <form onSubmit={save} className="flex flex-wrap items-end gap-3">
        <label className="min-w-56 grow">
          <span className="mb-1 block font-semibold">GitHub token for all repositories</span>
          <input className="field" name="token" type="password" autoComplete="off" required />
        </label>
        <button className="button button-primary" disabled={!!busy}>
          Save token
        </button>
      </form>
      {error && <ErrorNote>{error}</ErrorNote>}
      <Loaded state={vault}>
        {({ keys }) =>
          keys.length ? (
            <ul className="panel divide-y divide-line">
              {keys.map((key) => (
                <li key={key} className="flex items-center justify-between gap-4 px-4 py-2">
                  <span className="break-all">{key}</span>
                  <button type="button" className="button" disabled={!!busy} onClick={() => remove(key)}>
                    Delete
                  </button>
                </li>
              ))}
            </ul>
          ) : (
            <p>No credentials are stored.</p>
          )
        }
      </Loaded>
    </>
  );
}

function Notifications() {
  const channels = useApi<{ channels: string[] }>("/v1/notifications/channels");
  const [results, setResults] = useState<Record<string, boolean>>();
  const { busy, error, run } = useAction();

  async function test() {
    const outcome = await run("test", () =>
      api<{ results: Record<string, boolean> }>("/v1/notifications/test", "POST"),
    );
    setResults(outcome?.results);
  }

  return (
    <Loaded state={channels}>
      {(data) =>
        data.channels.length ? (
          <>
            <ul className="panel divide-y divide-line">
              {data.channels.map((name) => (
                <li key={name} className="flex justify-between px-4 py-3 capitalize">
                  <strong>{name}</strong>
                  {results && (results[name] ? "Delivered" : "Not delivered")}
                </li>
              ))}
            </ul>
            <button type="button" className="button" disabled={!!busy} onClick={test}>
              Send a test message
            </button>
            {error && <ErrorNote>{error}</ErrorNote>}
          </>
        ) : (
          <p>No channel is set up. Add a Slack, Discord, Teams or email address to your .env file and restart Zerra.</p>
        )
      }
    </Loaded>
  );
}

function Models() {
  const models = useApi<{ backends: { name: string; available: boolean; model: string | null }[] }>("/v1/llm/backends");
  return (
    <Loaded state={models}>
      {({ backends }) => (
        <ul className="panel divide-y divide-line">
          {backends.map((item) => (
            <li key={item.name} className="flex justify-between gap-4 px-4 py-3">
              <strong className="capitalize">{item.name}</strong>
              <span>{item.available ? `Ready${item.model ? `, using ${item.model}` : ""}` : "Not set up"}</span>
            </li>
          ))}
        </ul>
      )}
    </Loaded>
  );
}

function Sandbox() {
  const sandbox = useApi<{ message: string }>("/v1/sandbox/status");
  return <Loaded state={sandbox}>{(data) => <p>{data.message}</p>}</Loaded>;
}

export default function SettingsPage() {
  return (
    <>
      <PageHeader title="Settings">
        Most settings live in the .env file next to compose.yaml. The rules that pass or fail a scan live in zerra.yml.{" "}
        <a className="underline" href={`${GITHUB}#configuration`}>
          Read about configuration
        </a>
      </PageHeader>
      <SelfHostedOnly what="Change settings">
        <Section title="Credentials" text="Kept in an encrypted vault. Values are never shown again.">
          <Vault />
        </Section>
        <Section title="Notifications" text="Where Zerra tells you about new problems.">
          <Notifications />
        </Section>
        <Section title="AI fixes" text="Used only when you ask for one. Cloud providers receive the code around the problem.">
          <Models />
        </Section>
        <Section title="Testing fixes" text="Zerra runs your project's tests before it opens a pull request.">
          <Sandbox />
        </Section>
      </SelfHostedOnly>
    </>
  );
}

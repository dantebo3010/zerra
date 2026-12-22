"use client";

import Link from "next/link";
import type { FormEvent } from "react";
import { Eclipse } from "@/components/Eclipse";
import { Empty, ErrorNote, Loaded, PageHeader, SelfHostedOnly } from "@/components/ui";
import { api, useAction, useApi } from "@/lib/api";
import { plural, repoName, when } from "@/lib/format";
import { HOSTED } from "@/lib/hosted";
import type { Job, Repository } from "@/lib/types";

const isActive = (job: Job) => job.status === "queued" || job.status === "running";

function AddRepository({ onAdded }: { onAdded: () => void }) {
  const { busy, error, run } = useAction();

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const fields = Object.fromEntries(new FormData(form));
    const added = await run("add", async () => {
      const repository = await api<Repository>("/v1/repos", "POST", {
        url: fields.url,
        branch: fields.branch || null,
        github_token: fields.token || null,
      });
      await api(`/v1/queue/repos/${repository.id}/scan`, "POST", {});
      return true;
    });
    if (added) {
      form.reset();
      onAdded();
    }
  }

  return (
    <form onSubmit={submit} className="panel mb-8 grid items-end gap-4 p-5 text-sm sm:grid-cols-2 lg:grid-cols-4">
      <label className="sm:col-span-2">
        <span className="mb-1 block font-semibold">Repository address or folder</span>
        <input className="field" name="url" required placeholder="https://github.com/owner/name" />
      </label>
      <label>
        <span className="mb-1 block font-semibold">Branch (optional)</span>
        <input className="field" name="branch" placeholder="Default branch" />
      </label>
      <label>
        <span className="mb-1 block font-semibold">GitHub token (optional)</span>
        <input className="field" name="token" type="password" autoComplete="off" />
      </label>
      <div className="space-y-3 sm:col-span-2 lg:col-span-4">
        <p className="text-soft">
          A token is needed for private repositories and to open pull requests. Zerra keeps it in its encrypted vault.
        </p>
        <button className="button button-primary" disabled={!!busy}>
          Add and scan
        </button>
        {error && <ErrorNote>{error}</ErrorNote>}
      </div>
    </form>
  );
}

function RepositoryTable({ items, jobs, onChange }: { items: Repository[]; jobs: Job[]; onChange: () => void }) {
  const { busy, error, run } = useAction();

  async function act(id: string, work: () => Promise<unknown>) {
    await run(id, work);
    onChange();
  }

  return (
    <div className="space-y-4">
      {error && <ErrorNote>{error}</ErrorNote>}
      <div className="panel overflow-x-auto">
        <table className="table">
          <thead>
            <tr>
              <th>Grade</th>
              <th>Repository</th>
              <th>Latest scan</th>
              {!HOSTED && <th>Actions</th>}
            </tr>
          </thead>
          <tbody>
            {items.map((item) => {
              const job = jobs.find((entry) => entry.repo_id === item.id);
              const active = !!job && isActive(job);
              return (
                <tr key={item.id}>
                  <td>
                    <Eclipse grade={item.last_scan?.security_score} busy={active} className="size-10" />
                  </td>
                  <td>
                    <span className="font-semibold break-all">{repoName(item.url)}</span>
                    {item.branch && <span className="block text-soft">Branch {item.branch}</span>}
                  </td>
                  <td>
                    {active ? (
                      <span role="status">{job.status === "queued" ? "Waiting to scan" : "Scanning"}</span>
                    ) : job?.status === "failed" ? (
                      <span className="font-medium">Scan failed. {job.error}</span>
                    ) : item.last_scan ? (
                      <>
                        <Link
                          className="font-semibold underline"
                          href={`/dashboard/scans?id=${encodeURIComponent(item.last_scan.id)}`}
                        >
                          {plural(item.last_scan.findings_count, "problem")}
                        </Link>
                        <span className="block text-soft">{when(item.last_scan.completed_at)}</span>
                      </>
                    ) : (
                      "Not scanned yet"
                    )}
                  </td>
                  {!HOSTED && (
                    <td>
                      <div className="flex gap-2">
                        <button
                          type="button"
                          className="button"
                          disabled={!!busy || active}
                          onClick={() => act(item.id, () => api(`/v1/queue/repos/${item.id}/scan`, "POST", {}))}
                        >
                          Scan now
                        </button>
                        <button
                          type="button"
                          className="button"
                          disabled={!!busy || active}
                          onClick={() => {
                            if (window.confirm(`Stop watching ${repoName(item.url)}? Its past scans are kept.`)) {
                              void act(item.id, () => api(`/v1/repos/${item.id}`, "DELETE"));
                            }
                          }}
                        >
                          Remove
                        </button>
                      </div>
                    </td>
                  )}
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export default function RepositoriesPage() {
  const repositories = useApi<Repository[]>("/v1/repos", HOSTED ? undefined : 3000);
  const jobs = useApi<Job[]>(HOSTED ? null : "/v1/queue/jobs", 3000);
  const reload = () => {
    repositories.reload();
    jobs.reload();
  };

  return (
    <>
      <PageHeader title="Repositories">
        Zerra scans these when you ask, and on every push and pull request once the GitHub webhook is set up.
      </PageHeader>
      {!HOSTED && <AddRepository onAdded={reload} />}
      <Loaded state={repositories}>
        {(items) =>
          items.length ? (
            <RepositoryTable items={items} jobs={jobs.data ?? []} onChange={reload} />
          ) : (
            <Empty title="No repositories yet">Add one above and Zerra will scan it straight away.</Empty>
          )
        }
      </Loaded>
      {HOSTED && (
        <div className="mt-8">
          <SelfHostedOnly what="Add repositories">{null}</SelfHostedOnly>
        </div>
      )}
    </>
  );
}

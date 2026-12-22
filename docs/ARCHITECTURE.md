# Architecture

Zerra has three parts. The agent does the work, and the other two are ways to use it.

```mermaid
flowchart LR
    Browser --> Website["Website and dashboard<br/>frontend/"]
    Terminal --> CLI["zerra command<br/>cli/"]
    Website --> API
    CLI --> API
    GitHub -- webhook --> API
    subgraph Agent["Agent, agent/"]
        API["HTTP API<br/>routers/"] --> Scanner["Scanner<br/>scanner/"]
        API --> PR["Pull requests<br/>pr_engine.py"]
        API --> Runtime["Runtime protection<br/>orchestrator/"]
        API --> Pentest["API tests<br/>pentest.py"]
        Scanner --> DB[(SQLite)]
        PR --> Sandbox["Docker sandbox"]
    end
    PR --> GitHub
```

## A scan

1. `core/targets.py` checks the target. It must be an `https://` repository or a folder inside `ZERRA_SCAN_ROOTS`.
2. `scanner/repo_scanner.py` clones the repository to a temporary folder, or reads the local folder.
3. Three checks run: code rules (`sast.py`, with the rules in `scanner/rules/`), secrets (`secrets.py`) and dependencies (`sca.py`, which asks OSV).
4. `db/database.py` stores the result. Dismissed findings stay dismissed in later scans, because each finding has a fingerprint that does not depend on its line number.
5. `policy_engine.py` compares the result with `zerra.yml`.

## A pull request

1. `integrations/fix_generator.py` has a fix for common problems. When it has none, `llm_fix.py` can ask a model.
2. `pr_engine.py` creates a Git worktree and applies the fix there.
3. `sandbox.py` runs the project's tests in a container without network access.
4. The branch is pushed and the pull request is opened. Zerra never force-pushes and never commits to the default branch.

## Runtime protection

Your API sends each call to `POST /v1/evaluate` and gets back allow, verify or block. `graph/` looks at how many different records the caller read recently, and `sequential/` looks for patterns such as counting through IDs. `trust/` turns both into a trust score, and `policy/` can overrule the result. Traffic history and trust scores are kept in memory. Policies, revoked identities and reports are stored.

## The hosted demo

The public website runs the same agent through `agent/hosted.py`, which refuses every request that is not on a short list. It scans pasted code or a public repository in a temporary folder and deletes it afterwards. `vercel.json` deploys the website and this API together.

## Decisions

- **One backend.** Earlier versions had a second one in TypeScript with Postgres and Redis. Its features moved to the agent, so that SQLite and a single process are enough.
- **No login.** The API listens on your own machine only. `compose.yaml` binds both ports to `127.0.0.1`.
- **Rules are data.** A code rule is a few lines of YAML, so a contributor does not need to know the scanner.

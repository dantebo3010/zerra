<p align="center"><img src="docs/logo.png" alt="Zerra" width="640"></p>

Zerra finds security problems in your code, suggests fixes and opens pull requests. It runs on your own machine.

**[Try it in your browser](https://zerra-dev.vercel.app)** with your own code or any public GitHub repository. There is nothing to install.

[![CI](https://github.com/sjsreehari/zerra/actions/workflows/ci.yml/badge.svg)](https://github.com/sjsreehari/zerra/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

## What it does

- **Scans code** in Python, JavaScript, TypeScript, Go, Java, PHP and Rust, plus Dockerfiles, shell scripts and configuration files.
- **Finds secrets** such as cloud keys, tokens and private keys.
- **Checks dependencies** against the [OSV](https://osv.dev) vulnerability database and exports a list of them (CycloneDX SBOM).
- **Opens pull requests** with a fix. The fix is made in a separate Git worktree, so your working copy is not touched. If Docker is available, your tests run in a container first.
- **Reviews pull requests** through a GitHub webhook, with a comment and a commit status.
- **Tests a running API** for missing logins, exposed records and database errors. Every result comes with a request that proves it.
- **Watches API traffic** for one account reading many records, and blocks it.

## Quick start

### Scan once

You need Python 3.11 or later and Git.

```sh
pip install git+https://github.com/sjsreehari/zerra
zerra-agent scan .
```

To fail a build when a problem is serious, and to save a report that GitHub can show:

```sh
zerra-agent scan . --fail-on high --format sarif --output zerra.sarif
```

### Run the dashboard

You need Docker and Git.

```sh
git clone https://github.com/sjsreehari/zerra
cd zerra
docker compose up --detach --build --wait
```

Then open <http://localhost:3000/dashboard>. To stop it and keep your data, run `docker compose stop`.

`install.sh` (macOS and Linux) and `install.ps1` (Windows) do the same in one step. They install to `.zerra` in your home folder.

### Command line for the dashboard

The `zerra` command starts and stops the dashboard, manages stored credentials, and scans a folder without installing Python. You need Node.js 22 or later.

```sh
cd cli
npm ci && npm run build && npm link
zerra doctor
zerra scan .
```

## Configuration

### Settings

Every setting is optional. Copy [.env.example](.env.example) to `.env`, edit it, and start Zerra again.

| To do this | Set |
| --- | --- |
| Open pull requests | `GITHUB_TOKEN`, or save a token on the dashboard's settings page |
| Review pull requests | `GITHUB_WEBHOOK_SECRET` |
| Get AI fixes from a model on your machine | `OLLAMA_BASE_URL` |
| Get AI fixes from a cloud provider | `ANTHROPIC_API_KEY` or `OPENAI_API_KEY` |
| Get notified | `ZERRA_SLACK_WEBHOOK_URL`, `ZERRA_DISCORD_WEBHOOK_URL`, `ZERRA_TEAMS_WEBHOOK_URL` or the `ZERRA_SMTP_` settings |

A fine-grained GitHub token needs read and write access to contents, pull requests, issues and commit statuses.

To review pull requests, add a webhook to your repository for pull request events. Use the address `https://<your server>/v1/webhooks/github`, the content type `application/json` and the same secret.

### Rules for passing a scan

[zerra.yml](zerra.yml) sets the lowest grade and the number of problems you accept. It can also block a class of problem or accept a known one until a date. Zerra reads it from the folder it runs in, and uses it for the commit status on pull requests and for **Check policy** on the dashboard. A mistake in the file fails the check and says what is wrong.

### Files to skip

List them in `.zerraignore`, which uses the same format as `.gitignore`.

## Privacy

- Your code stays on your machine unless you ask for an AI fix from a cloud provider. That sends the code around the problem to the provider you set up.
- The dependency check sends package names and versions to OSV. Turn it off with `--offline`.
- Credentials go into your system's keychain, or into a file encrypted with AES-256-GCM.
- The API has no login, so it only accepts connections from your own machine. Put a login in front of it before you open it to a network.
- The website's demo scans what you send it on a server and does not keep it.

## Help and contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md) to set up the project, and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) to see how it fits together. Issues marked [good first issue](https://github.com/sjsreehari/zerra/labels/good%20first%20issue) are a good place to start.

Report security problems in Zerra privately, as described in [SECURITY.md](SECURITY.md).

## License

[Apache License 2.0](LICENSE)

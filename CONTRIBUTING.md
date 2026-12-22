# Contributing

Bug reports, rules, fixes and documentation are all welcome. Please follow the [code of conduct](CODE_OF_CONDUCT.md).

For a larger change, open an issue first so that we can agree on the approach.

## Set up

You need Git, Python 3.11 or later and Node.js 22 or later. Docker is optional.

```sh
git clone https://github.com/sjsreehari/zerra
cd zerra
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install --editable ".[dev]"
```

Start the API on port 8000 and, in a second terminal, the website on port 3000:

```sh
python -m agent serve
```

```sh
cd frontend
npm ci
npm run dev
```

## Test

| Part | Command |
| --- | --- |
| Agent | `ruff check agent && python -m pytest` |
| Agent, tests that use the internet | `python -m pytest -m network` |
| Website | `npm run lint && npm run build` in `frontend/` |
| Command line | `npm test` in `cli/` |

GitHub Actions runs the same commands on every pull request, and starts the Docker setup as well.

## Add a security rule

Rules live in `agent/scanner/rules/`, one file for each language. Copy a rule that looks similar and change it. Give it a severity, a CWE and an OWASP category.

Add two tests to `agent/tests/test_scanner_features.py`: code that the rule must find, and similar safe code that it must not find.

## Open a pull request

- Branch from `main`.
- Start the title with a type, such as `feat(scanner): find weak TLS versions` or `fix(cli): keep the exit code`. The types are `feat`, `fix`, `perf`, `docs`, `refactor`, `test`, `build`, `ci` and `chore`.
- Say what changed and why, and link the issue.
- Update the README when a command or setting changes.

Do not report security problems in Zerra as an issue. See [SECURITY.md](SECURITY.md).

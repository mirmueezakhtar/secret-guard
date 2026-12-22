# secret-guard

![tests](https://github.com/mirmueezakhtar/secret-guard/actions/workflows/tests.yml/badge.svg)

A git pre-commit hook that stops API keys, passwords, private keys and `.env` files before they reach a commit. Once a secret is pushed to GitHub, bots find it within minutes, and rotating it is the only fix. It is much cheaper to catch it on your own machine.

```
$ git commit -m "add payments"
BLOCKED FILE .env  (secrets file, add it to .gitignore)
SECRET settings.py:2  Database URL with password  post************rs
SECRET settings.py:3  Stripe secret key  sk_l************Wq

2 secret(s), 1 blocked file(s).
Commit stopped. Remove the secret, rotate it if it was real, or mark a false positive with '# secret-guard: allow' on that line. To skip once: git commit --no-verify
```

## Features

- 121 provider rules: AWS, Google Cloud, Azure, GitHub, GitLab, npm, PyPI, Docker Hub, OpenAI, Anthropic, Hugging Face, Groq, Stripe, Slack, Discord, Telegram, Twilio, SendGrid, database URLs, JWTs, private keys, JazzCash/Easypaisa salts and many more (`secret-guard rules` lists them)
- An entropy check for random-looking strings in unknown formats
- Blocks files that should never be committed: `.env`, `*.pem`, `*.key`, `id_rsa`, `.npmrc`, `credentials.json`, `terraform.tfstate` ... (`.env.example` and `*.pub` are allowed)
- Staged mode only looks at the lines you are adding, so it is fast and old code does not block you
- Git history scan to find secrets that were committed in the past
- Secrets are redacted in all output
- False positives: `# secret-guard: allow` on the line, a `.secretguardignore` file, or a baseline
- Text, JSON and SARIF output
- Standard library only

## Install

```bash
pip install git+https://github.com/mirmueezakhtar/secret-guard
cd your-repo
secret-guard install-hook
```

Or with the [pre-commit](https://pre-commit.com) framework:

```yaml
repos:
  - repo: https://github.com/mirmueezakhtar/secret-guard
    rev: main   # better: a commit hash, so updates do not come by surprise
    hooks:
      - id: secret-guard
```

The hook stops accidents. Anyone can skip it with `--no-verify`, so run the check in CI as well.

## Commands

| Command | What it does |
|---|---|
| `secret-guard staged` | scan staged changes (the hook runs this) |
| `secret-guard scan [paths]` | scan files or folders, default `.`. In a git repo, files that git ignores are left out, `--all-files` includes them |
| `secret-guard history [--rev main~50..main] [--max-count N]` | scan commits; default is all branches |
| `secret-guard baseline` | save current findings so only new ones fail |
| `secret-guard install-hook` | write `.git/hooks/pre-commit` |
| `secret-guard rules` | list the rules |

Global options: `-f text|json|sarif`, `--no-entropy`, `--baseline FILE`, `--no-color`.

Exit code is 1 when something was found, 2 on errors (for example not a git repo).

## Dealing with false positives

1. On the line: `API_KEY = "test-fixture-value-123"  # secret-guard: allow`
2. Whole files: add globs to `.secretguardignore` (one per line, e.g. `tests/fixtures/*`)
3. An old project with known findings: run `secret-guard baseline`, review and commit `.secret-guard-baseline.json`. Each finding is stored as `file:rule:hash-of-secret`, so moving the line does not break it, but changing the secret does.

Generic rules (`password = "..."`, `api_key = "..."`) only fire when the value looks random, so `password = "changeme"` in docs does not block you. Values like `${API_KEY}` or `your-key-here` are ignored.

## In CI

```yaml
- run: pip install git+https://github.com/mirmueezakhtar/secret-guard
- run: secret-guard -f sarif scan . > secrets.sarif
```

## How it works

For staged changes it runs `git diff --cached -U0` and only checks added lines, keeping track of real line numbers from the hunk headers. Key stores such as `.p12` are binary and show no lines in a diff, so file names are checked separately. Every line is matched against the provider regexes first; a specific match (like `ghp_...`) suppresses generic rules for the same text. Quoted strings of 32+ characters that are not hex and have Shannon entropy above 4.5 bits per character are reported as high-entropy. History mode is the same parser over `git log -p`.

## Compared to other tools

- **gitleaks** is the reference tool: very fast (Go), many rules, great for CI. It is a separate binary to install; this is a `pip install` that Python developers usually already have set up, with simple suppression options.
- **detect-secrets** (Yelp) works with baselines too and has plugins. It does not block secret files like `.env` by name, and its output is aimed at its audit workflow.

[leak-guard](https://github.com/mirmueezakhtar/leak-guard) is a Go version focused on speed for big repos.

## Limitations

- Regex and entropy can not see every secret, for example a short password in a config without a telling key name
- The entropy check can flag random IDs in test data; use the allow comment or the ignore file
- History scans of very large repos are slow in Python, use leak-guard or gitleaks there

## Development

```bash
pip install -e ".[dev]"
pytest
```

The tests build fake tokens from pieces at runtime, so this repository does not contain anything that looks like a real key.

## License

MIT

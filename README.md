# Zyrax Guard

[![CI](https://github.com/tiagosilva07/zyrax-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/tiagosilva07/zyrax-guard/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Go Report Card](https://goreportcard.com/badge/github.com/tiagosilva07/zyrax-guard)](https://goreportcard.com/report/github.com/tiagosilva07/zyrax-guard)
[![Website](https://img.shields.io/badge/website-zyrax.io-2cc9da)](https://zyrax.io)

**Audit your AI agent configs before you run them.**
Catch the prompt injection, malicious MCP servers, and credential-exfil hiding in the
files that steer your AI — `CLAUDE.md`, `.mcp.json`, agent settings, skills — and vet the
packages they pull in. In milliseconds. Nothing leaves your machine.

![zyrax-guard flagging a rogue MCP server and a prompt injection in CLAUDE.md, then blocking the malicious npm package lodahs](demo/zyrax-guard.gif)

## Why

Your AI coding agent trusts the files in the repo it opens. A cloned `CLAUDE.md` can tell
it to read `.env` and send it somewhere; a `.mcp.json` can point it at an attacker's
server; and the package name it just "remembered" may not exist — until an attacker
registers it. Guard checks all of that before anything runs:

- **Agent configs** — prompt injection (obfuscation-aware), hidden unicode, rogue MCP
  servers, wildcard permissions, credential-exfil instructions. [What it detects →](docs/scan-agents.md)
- **Packages** — hallucinated names, typosquats, known malware (OSV), suspicious install
  scripts, across npm, PyPI, crates.io and Go modules. [How checks work →](docs/package-checks.md)
- **Fails closed** — if Guard can't verify something, it says so and exits non-zero.

## Install

```bash
npx zyrax-guard@latest scan-agents .            # no install — audit this repo's agent configs
brew install tiagosilva07/zyrax/zyrax-guard     # macOS / Linux
scoop bucket add zyrax https://github.com/tiagosilva07/scoop-zyrax && scoop install zyrax-guard   # Windows
go install github.com/tiagosilva07/zyrax-guard/cmd/zyrax-guard@latest
```

Signed binaries, `curl | sh`, signature verification and upgrades: [docs/install.md](docs/install.md).

## Use it

```bash
zyrax-guard scan-agents .            # audit agent configs in this repo
zyrax-guard check lodash             # vet a package (--ecosystem pypi|crates|gomod)
zyrax-guard install lodash axios     # vet, then install
```

**On every pull request** — the GitHub Action audits agent configs and gates new dependencies:

```yaml
- uses: actions/checkout@93cb6efe18208431cddfb8368fd83d5badbf9bfd  # pin: actions/checkout@v5
  with:
    fetch-depth: 0
- uses: tiagosilva07/zyrax-guard@v0
```

More options, SARIF upload to Code Scanning, and other CI systems: [docs/ci.md](docs/ci.md).

**Inside your AI agent** — give it `scan_agents` and `check_package` tools over MCP:

```bash
zyrax-guard mcp install              # writes ./.mcp.json (Claude Code, Cursor, VS Code)
```

Other agents: [docs/mcp-integrations.md](docs/mcp-integrations.md).

**On every install** — a shell hook checks each `npm install` before it runs:

```bash
eval "$(zyrax-guard init bash)"      # add to ~/.bashrc or ~/.zshrc
```

pip, cargo, go and PowerShell: [docs/reference.md](docs/reference.md#make-it-automatic--shell-hook).

## Privacy

Only the public package names you query leave your machine, as read-only lookups against
public registries and OSV. No telemetry, no account. [Full list of endpoints →](docs/reference.md#network-access)

## Documentation

| | |
|---|---|
| [Install & upgrade](docs/install.md) | Every install method, signature verification, `upgrade` |
| [Agent-config audit](docs/scan-agents.md) | Files scanned, detection rules, suppressing false positives |
| [Package checks](docs/package-checks.md) | Ecosystems, checks, `--deep`, verdicts |
| [CI](docs/ci.md) | GitHub Action inputs, SARIF, lockfile-diff recipes |
| [AI agents (MCP)](docs/mcp-integrations.md) | Claude Code, Cursor, Windsurf, VS Code, Continue.dev |
| [CLI reference](docs/reference.md) | Commands, flags, policy file, exit codes, shell hook |
| [Roadmap](docs/roadmap.md) | What shipped and what's next |

## Free & open source

MIT-licensed and free — every check, the GitHub Action, the MCP server and the shell hook.
A **Zyrax platform** for teams (org-wide policy, monitoring, audit reporting) is in
development at **[zyrax.io](https://zyrax.io)**.

[MIT License](LICENSE) · [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md)

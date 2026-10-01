# depconf

Dependency confusion reconnaissance tool for security research.

depconf finds npm packages that a company's JavaScript refers to but nobody has registered on npmjs.com. An unregistered name is the opening for a dependency confusion attack: whoever registers it first can get their code pulled into the company's builds.

Use it only on targets you are authorized to test (your own systems, a client engagement, or a bug bounty program's scope).

## How it works

1. Collect JavaScript from a source: a live site, local files, a HAR recording or a GitHub organization.
2. Parse it and extract the package names it imports or requires.
3. Filter out names that cannot be real packages, to keep false positives down.
4. Check each remaining name against the npm registry, with results cached in SQLite.
5. Report the unregistered names on the console, as JSON, or to a Discord webhook.

## Install

Needs Python 3.10 or newer.

```bash
git clone https://github.com/rakhaxor/depconf.git
cd depconf
pip install -e .
playwright install chromium
```

The `recon` command also needs [subfinder](https://github.com/projectdiscovery/subfinder), and uses [httpx](https://github.com/projectdiscovery/httpx) when it is present. `depconf install-tools` installs both.

## Usage

```bash
# Scan a website for packages in its bundled JS
depconf scan --domain example.com

# Scan several domains from a file, one per line
depconf scan --domains-file targets.txt

# Full recon: enumerate subdomains, check which are alive, scan them
depconf recon --domain example.com --max-subs 100

# Analyze local JavaScript
depconf analyze --file bundle.js
depconf analyze --dir ./dist

# Parse a HAR file saved from browser devtools
depconf har --file recording.har

# Scan a GitHub organization
depconf github --org acme-corp

# Save results as JSON
depconf scan --domain example.com --output results.json
```

Every scanning command accepts these options:

| Option | Purpose |
| :-- | :-- |
| `--output` | Write the results to a JSON file. |
| `--notify-discord` | Discord webhook URL to send findings to. |
| `--concurrency` | Concurrent registry checks, default 5. |
| `--cache-path` | Registry cache location, default `~/.depconf/cache.db`. |

`depconf github` takes its token from `--token`, then the `GITHUB_TOKEN` environment variable, then the `gh` CLI.

## Tests

```bash
pip install -e '.[dev]'
pytest
```

# Project SafeShare

An offline, read-only CLI for the moment before you share a project directory.
It inventories selected files, flags likely credentials, hidden paths, policy
violations, links and incomplete reads, and produces a compact review report.
It does not certify security and never publishes, copies, removes or edits input.
[Русская документация](README.ru.md).

## Quick start

Requires Python 3.10+ and POSIX filesystem descriptor support (Linux; other
POSIX systems with the required operations may work). Windows native scanning
is intentionally refused; use a local POSIX environment. No runtime packages,
network, accounts or API keys. Run from the extracted source directory:

```sh
python -m project_safeshare /path/to/your/project
python -m project_safeshare /path/to/your/project --json
python -m project_safeshare /path/to/your/project --show-paths
python -m unittest discover -s tests -v
```

Optional: `python -m pip install .` if local setuptools>=61 and a build
backend are available; the installed command is `project-safeshare`.
The built-in module invocation avoids downloads or installation.

## Report and behavior

- **0:** no review findings in the selected, scanned scope (not an all-clear).
- **1:** review needed; includes suspicious entries or incomplete scans.
- **2:** invalid input or policy, or unsupported platform.

Default reports include IDs local to that run, fixed rule identifiers, status,
counts and inspected-byte counts, never snippets or matched values. `--show-paths`
is an explicit opt-in to show relative filenames, including finding locations,
except names matching built-in content rules. Treat even this metadata as private;
patterns do not identify all sensitive filenames. JSON is printed to stdout; the
CLI never creates a report inside the directory or exports a supposedly safe archive.
IDs are not stable across runs; filesystem order may vary. Quote output in a terminal
rather than evaluating it. The scanner follows no symlinks, including root ancestors,
and refuses hardlinked/special files. It expects a static local filesystem.

Filename rules include `.env` variants, several credential filenames, common key
extensions, databases and unknown hidden paths. UTF-8 content rules look for likely
credential assignments, private-key markers, Bearer tokens, credential URLs,
and likely GitHub tokens even without an assignment. The GitHub rule uses
[documented token prefixes](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/about-authentication-to-github#githubs-token-formats)
and a conservative minimum token-like suffix, including in concatenated filenames.
Ordinary prefixes and common configuration words are not findings by themselves;
the rule does not validate tokens, checksums or ownership.
Binary/non-UTF-8 files, symlinks, hardlinks, unreadable items and truncated scans
are review findings. Well-known metadata such as `.github` and `.gitignore` is
not flagged solely for being hidden. False positives are expected; no automatic
removal or remediation is performed.

## Policy

Optional JSON policy supplied via `--policy policy.json`:

```json
{
  "allow": ["src/*", "README.md"],
  "deny": ["private", "private/*", "*.backup"],
  "ignore_dirs": [".git", "__pycache__", ".venv"],
  "max_file_bytes": 131072,
  "max_total_bytes": 8388608,
  "max_entries": 10000,
  "max_depth": 32
}
```

Globs are case-sensitive Python `fnmatchcase` patterns against relative POSIX
paths (`*` also matches `/`). `deny` always wins and refuses reads of matching
entries; denying a directory stops descent. `allow` limits ordinary file content
reads (empty list means all). `ignore_dirs` matches directory basenames and
replaces defaults when present: `.git`, `.venv`, `node_modules`, `__pycache__`,
`build`, `dist`. Ignored/excluded locations are not inspected, but appear as
exclusions in the report. Link and risky-name checks still apply before ordinary
file allow patterns; an ignored directory is an explicit uninspected exception.
Policy validation rejects unknown/duplicate fields, traversal, absolute paths and
bad types. Maximum limits are 1 MiB per file, 50 MiB total, 100,000 directory
entries and depth 64 (root depth 1). The optional policy is capped at 64 KiB.
No regex or executable code can be supplied through policy.

## What next?

Review every finding, inspect omitted paths manually, use a dedicated secret
scanner and review Git history, then check permissions and licensing before
publication. Never treat a no-findings result as authorization to share. See
[SECURITY.md](SECURITY.md). MIT licensed, contributions welcome.

# fim-guard

A small file integrity monitor (FIM). It records a fingerprint of every file in a folder, then later tells you which files were added, removed, changed or had their permissions changed. That is how defenders spot a web shell dropped on a server or a config file that was quietly edited.

Pure Python, no third-party packages.

## How it works

1. `init` walks the folder and records each file's **SHA-256 hash**, size and permission bits in a baseline file.
2. The baseline is **signed with HMAC-SHA256** using a secret key from the `FIM_KEY` environment variable. If an attacker edits files and then edits the baseline to match, the signature no longer matches and `check` raises an alert. Without the key they can't produce a valid signature.
3. `check` scans the folder again, verifies the signature, and compares.

Design choices worth knowing:

- Files are hashed in 1 MB chunks, so large files don't need to fit in memory.
- A change that keeps the file size the same is still caught, because the hash changes.
- Symbolic links are recorded by their target and never followed, so a link can't pull files from outside the folder into the scan.
- Signatures are compared with `hmac.compare_digest` (constant time).
- The baseline file is written with `0600` permissions.

## How to run

Requires Python 3.10+.

```bash
export FIM_KEY="a-long-random-secret"        # keep this off the monitored server if you can

python -m fim_guard init /var/www/html -b baseline.json -x "*.log" -x cache
python -m fim_guard check /var/www/html -b baseline.json
```

Example after someone edits a page and uploads a PHP file:

```
ADDED     uploads/shell.php
MODIFIED  index.html
PERMS     config.php  0o640 -> 0o777
```

Exit codes make it easy to use from cron or a CI job:

| Code | Meaning |
| --- | --- |
| 0 | no changes |
| 3 | changes found |
| 4 | baseline missing, unreadable, tampered with, or wrong key |
| 1 | usage error (missing key or folder) |

Add `--json` to `check` for machine-readable output. Install it as a command with `pip install .`, then run `fim-guard ...`.

Example cron line that emails you when something changes (assuming the server has `mail` set up):

```
0 * * * * FIM_KEY=... fim-guard check /var/www/html -b /root/baseline.json || echo "FIM alert" | mail -s "FIM alert" you@example.com
```

## Tests

```bash
pip install pytest
pytest -q
```

Tests cover hashing against a known SHA-256 value, exclusions, each kind of change, same-size edits, permission changes, a tampered baseline, a wrong key, symlink handling and the CLI exit codes.

## Project structure

```
fim_guard/core.py   scanning, signing, comparing
fim_guard/cli.py    init and check commands
tests/              pytest tests
```

## Limitations

An attacker who gets root on the machine and also finds the key can rewrite the baseline. Real deployments keep the baseline and key on a separate system. This tool also checks on demand rather than watching files live.

## Screenshots

_Add a screenshot of a check run here._

## Possible next steps

- Live monitoring with inotify (Linux) or watchdog
- Store baselines on a remote server
- Send alerts to Slack or email directly

## License

MIT

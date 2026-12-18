"""Scanning, baseline signing and comparison.

A baseline is a JSON file listing every file's SHA-256 hash, size and permission
bits. It is signed with HMAC-SHA256 using a secret key, so someone who changes
files on the server can't quietly rewrite the baseline to hide it unless they
also have the key.
"""

from __future__ import annotations

import fnmatch
import hashlib
import hmac
import json
import os
import stat
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

CHUNK = 1024 * 1024
FORMAT_VERSION = 1


class BaselineError(Exception):
    """The baseline is missing, unreadable, or its signature does not match."""


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        # Read in chunks so large files don't need to fit in memory.
        while chunk := fh.read(CHUNK):
            h.update(chunk)
    return h.hexdigest()


def is_excluded(rel: str, patterns: list[str]) -> bool:
    parts = rel.split("/")
    return any(fnmatch.fnmatch(rel, p) or any(fnmatch.fnmatch(part, p) for part in parts) for p in patterns)


def scan(root: Path, exclude: list[str] | None = None) -> dict[str, dict]:
    """Return {relative_path: {sha256, size, mode}} for every regular file under root.

    Symbolic links are recorded by their target instead of being followed, so a link
    can't be used to pull files from outside the monitored folder into the scan.
    """
    exclude = exclude or []
    root = root.resolve()
    entries: dict[str, dict] = {}
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        rel_dir = Path(dirpath).relative_to(root).as_posix()
        dirnames[:] = sorted(
            d for d in dirnames if not is_excluded(d if rel_dir == "." else f"{rel_dir}/{d}", exclude)
        )
        for name in sorted(filenames):
            full = Path(dirpath) / name
            rel = full.relative_to(root).as_posix()
            if is_excluded(rel, exclude):
                continue
            st = full.lstat()
            if stat.S_ISLNK(st.st_mode):
                entries[rel] = {"symlink": os.readlink(full), "mode": oct(stat.S_IMODE(st.st_mode))}
            elif stat.S_ISREG(st.st_mode):
                try:
                    digest = sha256_file(full)
                except OSError as e:
                    entries[rel] = {"error": str(e)}
                    continue
                entries[rel] = {"sha256": digest, "size": st.st_size, "mode": oct(stat.S_IMODE(st.st_mode))}
    return entries


def _canonical(payload: dict) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()


def sign(payload: dict, key: bytes) -> str:
    return hmac.new(key, _canonical(payload), hashlib.sha256).hexdigest()


def create_baseline(root: Path, key: bytes, exclude: list[str] | None = None) -> dict:
    payload = {
        "version": FORMAT_VERSION,
        "root": str(root.resolve()),
        "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "exclude": exclude or [],
        "files": scan(root, exclude),
    }
    return {"payload": payload, "hmac": sign(payload, key)}


def save_baseline(baseline: dict, path: Path) -> None:
    path.write_text(json.dumps(baseline, indent=2, sort_keys=True))
    os.chmod(path, 0o600)


def load_baseline(path: Path, key: bytes) -> dict:
    try:
        data = json.loads(path.read_text())
        payload, mac = data["payload"], data["hmac"]
    except (OSError, ValueError, KeyError, TypeError) as e:
        raise BaselineError(f"cannot read baseline {path}: {e}") from e
    # compare_digest takes the same time whether the first or last character differs.
    if not hmac.compare_digest(sign(payload, key), str(mac)):
        raise BaselineError("baseline signature does not match: the file was changed or the key is wrong")
    return payload


@dataclass
class Changes:
    added: list[str] = field(default_factory=list)
    removed: list[str] = field(default_factory=list)
    modified: list[str] = field(default_factory=list)
    permissions: list[tuple[str, str, str]] = field(default_factory=list)

    @property
    def clean(self) -> bool:
        return not (self.added or self.removed or self.modified or self.permissions)

    def to_dict(self) -> dict:
        return {
            "added": self.added,
            "removed": self.removed,
            "modified": self.modified,
            "permissions": [{"path": p, "old": o, "new": n} for p, o, n in self.permissions],
        }


def compare(old: dict[str, dict], new: dict[str, dict]) -> Changes:
    changes = Changes()
    for path in sorted(new.keys() - old.keys()):
        changes.added.append(path)
    for path in sorted(old.keys() - new.keys()):
        changes.removed.append(path)
    for path in sorted(old.keys() & new.keys()):
        a, b = old[path], new[path]
        content_a = a.get("sha256") or a.get("symlink")
        content_b = b.get("sha256") or b.get("symlink")
        if content_a != content_b:
            changes.modified.append(path)
        elif a.get("mode") != b.get("mode"):
            changes.permissions.append((path, a.get("mode", "?"), b.get("mode", "?")))
    return changes


def check(root: Path, baseline_path: Path, key: bytes) -> Changes:
    payload = load_baseline(baseline_path, key)
    return compare(payload["files"], scan(root, payload.get("exclude", [])))

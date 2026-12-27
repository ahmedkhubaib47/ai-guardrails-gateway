"""Append-only, hash-chained audit log (JSON Lines).

Each entry carries the SHA-256 hash of the previous entry plus its own
canonical content, so editing, deleting, or reordering any historical
entry breaks verification from that point on. This gives tamper
*evidence*, not tamper proofing: an attacker who can rewrite the whole
file can rebuild the chain, which is why production deployments anchor
the head hash externally. The gateway logs decisions and reason codes
only -- never raw prompt text, PII, or secret values.
"""

from __future__ import annotations

import hashlib
import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping

GENESIS_HASH = "0" * 64


def _canonical(payload: Mapping[str, Any]) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def entry_hash(prev_hash: str, payload: Mapping[str, Any]) -> str:
    return hashlib.sha256((prev_hash + _canonical(payload)).encode("utf-8")).hexdigest()


def verify_entries(entries: list[Mapping[str, Any]]) -> tuple[bool, str]:
    """Verify sequence numbers and the hash chain. Returns (ok, message)."""
    prev_hash = GENESIS_HASH
    for expected_seq, entry in enumerate(entries):
        if entry.get("seq") != expected_seq:
            return False, f"entry {expected_seq}: sequence mismatch (got {entry.get('seq')})"
        if entry.get("prev_hash") != prev_hash:
            return False, f"entry {expected_seq}: prev_hash does not match the prior entry"
        payload = {k: v for k, v in entry.items() if k not in ("hash", "prev_hash")}
        if entry_hash(prev_hash, payload) != entry.get("hash"):
            return False, f"entry {expected_seq}: hash mismatch (content was modified)"
        prev_hash = entry["hash"]
    return True, f"chain verified over {len(entries)} entries"


def verify_file(path: str | Path) -> tuple[bool, str]:
    entries = []
    for line_number, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            entries.append(json.loads(line))
        except json.JSONDecodeError:
            return False, f"line {line_number}: not valid JSON"
    return verify_entries(entries)


class AuditLog:
    """In-memory chain with optional JSONL persistence (append mode)."""

    def __init__(
        self,
        path: str | Path | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self.path = Path(path) if path else None
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._lock = threading.Lock()
        self._entries: list[dict[str, Any]] = []
        if self.path and self.path.exists() and self.path.stat().st_size > 0:
            # Resume an existing chain rather than forking it.
            existing = [
                json.loads(line)
                for line in self.path.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            ok, message = verify_entries(existing)
            if not ok:
                raise ValueError(f"refusing to append to a broken audit chain: {message}")
            self._entries = existing

    @property
    def entries(self) -> list[dict[str, Any]]:
        return [dict(e) for e in self._entries]

    @property
    def head_hash(self) -> str:
        return self._entries[-1]["hash"] if self._entries else GENESIS_HASH

    def append(self, event: Mapping[str, Any]) -> dict[str, Any]:
        with self._lock:
            prev_hash = self.head_hash
            payload: dict[str, Any] = {
                "seq": len(self._entries),
                "timestamp": self._clock().isoformat(),
                **dict(event),
            }
            entry = {
                **payload,
                "prev_hash": prev_hash,
                "hash": entry_hash(prev_hash, payload),
            }
            self._entries.append(entry)
            if self.path:
                with self.path.open("a", encoding="utf-8") as handle:
                    handle.write(_canonical(entry) + "\n")
            return dict(entry)

    def verify(self) -> tuple[bool, str]:
        return verify_entries(self._entries)

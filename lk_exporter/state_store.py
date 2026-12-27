"""Persistent finding state for the auto-close loop.

Tracks findings across collection cycles. A finding absent for
`grace_cycles` consecutive cycles transitions from open → closed and
a synthetic close notification is returned for the transport to ship.
"""

from __future__ import annotations

import json
import logging
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from lk_exporter.schema import Finding, Target

log = logging.getLogger("lk_exporter.state_store")

_STATE_DIR = Path(".lk_state")
_FINDINGS_FILE = _STATE_DIR / "finding_state.json"


def _now_iso() -> str:
    return datetime.now(UTC).isoformat()


class StateStore:
    """Tracks finding identity and state across collection cycles.

    Call `reconcile(findings)` after each cycle to receive:
      - The same findings with stable IDs and first_seen populated
      - A list of auto-close Finding objects (state='closed') ready to ship
    """

    def __init__(self, grace_cycles: int = 2, state_dir: Path | None = None) -> None:
        self.grace_cycles = grace_cycles
        self.state_dir = state_dir or _STATE_DIR
        self.findings_file = self.state_dir / "finding_state.json"
        # fingerprint → {finding_id, first_seen, last_seen, absent_cycles, state, snapshot}
        self._entries: dict[str, dict[str, Any]] = {}
        self._load()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def reconcile(self, findings: list[Finding]) -> tuple[list[Finding], list[Finding]]:
        """Update state with this cycle's findings.

        Returns (enriched_findings, closed_findings).
        enriched_findings have stable IDs and accurate first_seen.
        closed_findings are synthetic Finding objects with state='closed'.
        """
        now = _now_iso()
        seen: set[str] = set()

        for f in findings:
            key = _fp(f)
            seen.add(key)

            if key in self._entries:
                entry = self._entries[key]
                f.finding_id = entry["finding_id"]
                f.first_seen = entry["first_seen"]
                entry["last_seen"] = now
                entry["absent_cycles"] = 0
                if entry["state"] == "closed":
                    log.info("Finding reopened: %s / %s", f.module, f.title[:60])
                entry["state"] = "open"
                entry["snapshot"] = _snap(f)
            else:
                self._entries[key] = {
                    "finding_id": f.finding_id,
                    "first_seen": now,
                    "last_seen": now,
                    "absent_cycles": 0,
                    "state": "open",
                    "snapshot": _snap(f),
                }

        closed: list[Finding] = []
        for key, entry in self._entries.items():
            if key in seen or entry["state"] == "closed":
                continue
            entry["absent_cycles"] = entry.get("absent_cycles", 0) + 1
            if entry["absent_cycles"] >= self.grace_cycles:
                log.info(
                    "Auto-closing after %d absent cycles: %s",
                    entry["absent_cycles"],
                    entry.get("snapshot", {}).get("title", "?")[:60],
                )
                entry["state"] = "closed"
                closed.append(_make_closed(entry, now))

        self._save()
        return findings, closed

    def open_count(self) -> int:
        return sum(1 for e in self._entries.values() if e["state"] == "open")

    def closed_count(self) -> int:
        return sum(1 for e in self._entries.values() if e["state"] == "closed")

    def all_entries(self) -> dict[str, dict[str, Any]]:
        return dict(self._entries)

    # ------------------------------------------------------------------
    # Persistence
    # ------------------------------------------------------------------

    def _load(self) -> None:
        if self.findings_file.exists():
            try:
                self._entries = json.loads(self.findings_file.read_text())
                log.debug("Loaded %d finding state entries", len(self._entries))
            except (OSError, json.JSONDecodeError) as exc:
                log.warning("Could not load finding state (%s) — starting fresh", exc)
                self._entries = {}

    def _save(self) -> None:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.findings_file.write_text(json.dumps(self._entries, indent=2))


# ------------------------------------------------------------------
# Module-level helpers
# ------------------------------------------------------------------

def _fp(f: Finding) -> str:
    """Stable fingerprint for a finding across cycles.

    Uses module, host, category, and stable identity fields from evidence
    (such as package/osv_id/port) rather than mutable counts in title.
    """
    base = f"{f.module}:{f.target.host}:{f.category}"
    pkg = f.evidence.get("package")
    osv_id = f.evidence.get("osv_id")
    if pkg or osv_id:
        return f"{base}:{pkg or ''}:{osv_id or ''}"
    if "port" in f.evidence:
        return f"{base}:{f.evidence['port']}"
    stable_title = re.sub(r"\b\d+\b", "#", f.title[:80])
    return f"{base}:{stable_title}"


def _snap(f: Finding) -> dict[str, Any]:
    return {
        "agent_id": f.agent_id,
        "module": f.module,
        "category": f.category,
        "severity": f.severity,
        "title": f.title,
        "evidence": f.evidence,
        "host": f.target.host,
        "hostname": f.target.hostname,
    }


def _make_closed(entry: dict[str, Any], now: str) -> Finding:
    snap = entry.get("snapshot", {})
    return Finding(
        agent_id=snap.get("agent_id", ""),
        module=snap.get("module", "discovery"),  # type: ignore[arg-type]
        target=Target(
            host=snap.get("host", "unknown"),
            hostname=snap.get("hostname"),
            in_scope=True,
        ),
        category=snap.get("category", "unknown"),
        severity=snap.get("severity", "info"),  # type: ignore[arg-type]
        title=snap.get("title", "Unknown finding"),
        evidence=snap.get("evidence", {}),
        finding_id=entry["finding_id"],
        first_seen=entry["first_seen"],
        last_seen=now,
        state="closed",
    )

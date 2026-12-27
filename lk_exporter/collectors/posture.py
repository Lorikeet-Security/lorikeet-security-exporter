"""Posture collector - patch compliance rollup across the fleet.

Aggregates findings from the patch and inventory modules to produce a
fleet-level compliance picture. Runs after (and consumes output from)
patch and inventory.

The rollup is advisory. The platform computes the compliance score and its
band from the findings themselves — this label used to be rendered next to
that score on the same host card and routinely disagreed with it, so a host
could read "82" in green and "Poor" in the same breath.
"""

from __future__ import annotations

import socket
from collections import defaultdict

from lk_exporter.collectors.base import BaseCollector
from lk_exporter.collectors.inventory import InventoryCollector
from lk_exporter.collectors.patch import PatchCollector
from lk_exporter.schema import Finding, Target


class PostureCollector(BaseCollector):
    name = "posture"

    def collect(
        self,
        targets: list[str] | None = None,
        prior_findings: list[Finding] | None = None,
    ) -> list[Finding]:
        local_ip = self._local_ip()
        if not self.scope.is_in_scope(local_ip):
            self.log.warning("Local host %s not in scope; skipping posture", local_ip)
            return []

        if prior_findings is not None:
            all_findings = [
                f for f in prior_findings if f.module in ("patch", "inventory")
            ]
        else:
            patch_col = PatchCollector(self.scope, self.concurrency, self.agent_id)
            patch_findings = patch_col.collect(targets)

            inv_col = InventoryCollector(self.scope, self.concurrency, self.agent_id)
            inv_findings = inv_col.collect(targets)

            all_findings = patch_findings + inv_findings

        return self._rollup(local_ip, all_findings)

    def _local_ip(self) -> str:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect(("8.8.8.8", 80))
                return s.getsockname()[0]
        except OSError:
            return "127.0.0.1"

    def _rollup(self, local_ip: str, sub_findings: list[Finding]) -> list[Finding]:
        target = Target(host=local_ip, hostname=socket.gethostname())

        by_severity: dict[str, int] = defaultdict(int)
        critical_items: list[str] = []

        for f in sub_findings:
            if f.severity in ("critical", "high", "medium", "low"):
                by_severity[f.severity] += 1
            if f.severity in ("critical", "high"):
                critical_items.append(f.title)

        # total_pending, not len(pending_packages): the shipped list is capped,
        # so counting it under-reported every host that exceeded the cap.
        pending_count = sum(
            int(f.evidence.get("total_pending", len(f.evidence.get("pending_packages", []))))
            for f in sub_findings
            if f.category == "pending-updates"
        )

        if by_severity.get("critical", 0) > 0:
            posture_severity = "critical"
            posture_label = "Critical"
        elif by_severity.get("high", 0) > 0:
            posture_severity = "high"
            posture_label = "Poor"
        elif by_severity.get("medium", 0) > 0 or pending_count > 10:
            posture_severity = "medium"
            posture_label = "Fair"
        else:
            posture_severity = "low"
            posture_label = "Good"

        rollup = Finding(
            module="posture",
            target=target,
            category="patch-compliance-rollup",
            severity=posture_severity,  # type: ignore[arg-type]
            title=f"Patch compliance posture: {posture_label}",
            evidence={
                "severity_counts": dict(by_severity),
                "pending_updates": pending_count,
                "critical_findings": critical_items[:10],
                "total_sub_findings": len(sub_findings),
            },
        )
        return [self._stamp(rollup)]

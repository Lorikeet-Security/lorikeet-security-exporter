"""Scope enforcement - the hard gate that every collector checks before touching a host.

Out-of-scope hosts are never contacted, logged, or emitted as findings.
"""

from __future__ import annotations

import ipaddress
import logging
import re
import socket

log = logging.getLogger("lk_exporter.scope")

_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*"
    r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$"
)


def _is_valid_hostname(value: str) -> bool:
    return bool(_HOSTNAME_RE.match(value)) and not all(
        part.isdigit() for part in value.split(".")
    )


class ScopeEnforcer:
    """Validates targets against the configured allowlist.

    Accepts CIDR ranges (e.g. 10.0.0.0/16) and exact hostnames.
    All checks are additive - a host is in scope if it matches *any* entry.
    """

    def __init__(self, scope_entries: list[str]) -> None:
        self._networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        self._hostnames: set[str] = set()

        for entry in scope_entries:
            entry = entry.strip()
            if not entry:
                continue
            if "/" in entry:
                try:
                    self._networks.append(ipaddress.ip_network(entry, strict=False))
                except ValueError:
                    log.warning("Ignoring invalid CIDR in scope: %r", entry)
                continue
            try:
                self._networks.append(ipaddress.ip_network(entry, strict=False))
                continue
            except ValueError:
                pass
            if _is_valid_hostname(entry):
                self._hostnames.add(entry.lower())
            else:
                log.warning("Ignoring invalid hostname in scope: %r", entry)

    def is_in_scope(self, host: str) -> bool:
        """Return True if *host* (IP string, CIDR, or hostname) is within the configured scope."""
        host = host.strip()
        if not host:
            return False

        # Direct hostname match
        if host.lower() in self._hostnames:
            return True

        # CIDR target check
        if "/" in host:
            try:
                target_net = ipaddress.ip_network(host, strict=False)
            except ValueError:
                return False
            return any(
                target_net.version == net.version and target_net.subnet_of(net)
                for net in self._networks
            )

        # Literal IP address check
        try:
            addr = ipaddress.ip_address(host)
            return any(addr in net for net in self._networks)
        except ValueError:
            pass

        # Validate hostname before attempting DNS resolution
        if not _is_valid_hostname(host):
            return False

        try:
            records = socket.getaddrinfo(host, None)
        except OSError:
            return False

        for record in records:
            ip_str = record[4][0].split("%", 1)[0]
            try:
                addr = ipaddress.ip_address(ip_str)
            except ValueError:
                continue
            if any(addr in net for net in self._networks):
                return True
        return False

    def in_scope_hosts(self, hosts: list[str]) -> list[str]:
        return [h for h in hosts if self.is_in_scope(h)]

    def enumerate_ips(self) -> list[str]:
        """Return all individual IPs from configured CIDR ranges.

        /32 → single host. /31 → both addresses (RFC 3021). Larger → .hosts()
        (excludes network/broadcast). Capped at 65 536 IPs per range.
        """
        ips: list[str] = []
        for net in self._networks:
            if net.num_addresses == 1:
                # /32 — single host
                ips.append(str(net.network_address))
            elif net.num_addresses == 2:
                # /31 — both addresses are usable (RFC 3021)
                ips.extend(str(a) for a in net)
            else:
                ips.extend(str(h) for h in list(net.hosts())[:65536])
        ips.extend(self._hostnames)
        return ips

    def __repr__(self) -> str:
        return (
            f"ScopeEnforcer(networks={len(self._networks)}, hostnames={len(self._hostnames)})"
        )

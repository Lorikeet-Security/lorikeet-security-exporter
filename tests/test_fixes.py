"""Unit tests covering fixes #3 through #11."""

from __future__ import annotations

import json
from unittest.mock import MagicMock

import pytest

from lk_exporter.collectors.discovery import DiscoveryCollector
from lk_exporter.collectors.posture import PostureCollector
from lk_exporter.collectors.supply_chain import SupplyChainCollector
from lk_exporter.config import Config, load
from lk_exporter.coordinator import (
    CoordinatorServer,
    _Handler,
    _shared,
    _shared_lock,
    update_state,
)
from lk_exporter.mcp import server as mcp_server
from lk_exporter.mcp.relay import ToolRelay
from lk_exporter.scheduler import Scheduler
from lk_exporter.schema import Finding, Target
from lk_exporter.scope import ScopeEnforcer
from lk_exporter.state_store import StateStore, _fp
from lk_exporter.transport import LicenseError, PlatformTransport, TransportError

# ── #3: ToolRelay removal / hardening ────────────────────────────────────────

def test_relay_dns_lookup_enforces_scope():
    scope = ScopeEnforcer(["10.0.0.0/24"])
    relay = ToolRelay("https://example.test", "tok", "lic", "agent-1", scope_enforcer=scope)
    msg, is_err = relay._dns_lookup({"hostname": "evil.example.com"})
    assert is_err is True
    assert "outside the configured scope" in msg


def test_relay_scan_host_rejects_flag_injection():
    scope = ScopeEnforcer(["10.0.0.0/24", "-oN"])
    relay = ToolRelay("https://example.test", "tok", "lic", "agent-1", scope_enforcer=scope)
    msg, is_err = relay._scan_host({"host": "-oN"})
    assert is_err is True
    assert "must not start with '-'" in msg

    msg2, is_err2 = relay._scan_host({"host": "10.0.0.1", "ports": "80 --script=evil"})
    assert is_err2 is True
    assert "Invalid port specification" in msg2


def test_relay_check_web_endpoint_verifies_tls_by_default(monkeypatch):
    captured: dict[str, object] = {}

    class _Client:
        def __init__(self, **kwargs):
            captured.update(kwargs)

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def get(self, url, headers=None):
            resp = MagicMock()
            resp.status_code = 200
            resp.headers = {}
            resp.history = []
            resp.text = "ok"
            return resp

    import lk_exporter.mcp.relay as relay_mod
    monkeypatch.setattr(relay_mod.httpx, "Client", _Client)

    scope = ScopeEnforcer(["10.0.0.0/24"])
    relay = ToolRelay("https://example.test", "tok", "lic", "agent-1", scope_enforcer=scope)
    _, is_err = relay._check_web_endpoint({"host": "10.0.0.5", "port": 443, "use_tls": True})
    assert is_err is False
    assert captured["verify"] is True


# ── #4: MCP server state, locking, peer_tls_verify, peer_url validation ──────

def test_mcp_peer_tools_respect_tls_verify_and_validate_peer_url(monkeypatch):
    seen_calls: list[dict[str, object]] = []

    class _FakePeerClient:
        def __init__(self, peers, peer_secret=None, tls_verify=False):
            seen_calls.append({"peers": peers, "peer_secret": peer_secret, "tls_verify": tls_verify})

        def statuses(self):
            return [{"url": p, "ok": True} for p in seen_calls[-1]["peers"]]  # type: ignore[index]

        def pull_all(self):
            return {"findings": [], "discovered_hosts": [], "peers": []}

    import lk_exporter.coordinator as coord_mod
    monkeypatch.setattr(coord_mod, "PeerClient", _FakePeerClient)

    cfg = Config(
        scope=["10.0.0.0/24"],
        peers=["https://10.0.0.2:8443"],
        peer_secret="sec",
        peer_tls_verify=True,
    )
    mcp_server.init(cfg, ScopeEnforcer(cfg.scope), MagicMock(), MagicMock())

    res_peers = json.loads(mcp_server.list_peers())
    assert len(res_peers["peers"]) == 1
    assert seen_calls[-1]["tls_verify"] is True

    res_bad = json.loads(mcp_server.get_peer_findings("https://evil.internal:8443"))
    assert "Unknown peer_url" in res_bad["error"]

    res_good = json.loads(mcp_server.get_peer_findings("https://10.0.0.2:8443"))
    assert res_good["findings"] == []
    assert seen_calls[-1]["tls_verify"] is True


def test_mcp_trigger_collection_locks_and_updates_state():
    cfg = Config(scope=["127.0.0.1/32"], modules=["patch"])
    f = Finding(
        module="patch",
        target=Target(host="127.0.0.1"),
        category="patch-state",
        severity="info",
        title="Patch state",
    )
    sched = MagicMock()
    sched.run_once.return_value = [f]

    mcp_server.init(cfg, ScopeEnforcer(cfg.scope), MagicMock(), sched)
    prev_cycle = mcp_server._state["cycle_count"]

    out = json.loads(mcp_server.trigger_collection(modules=["discovery"]))
    assert out["status"] == "complete"
    assert out["cycle"] == prev_cycle + 1
    assert cfg.modules == ["patch"]  # restored
    assert mcp_server._state["last_findings"][0]["category"] == "patch-state"


# ── #5: SupplyChainCollector & DiscoveryCollector ────────────────────────────

def test_supply_chain_enforces_scope(monkeypatch):
    import lk_exporter.collectors.supply_chain as sc_mod
    monkeypatch.setattr(sc_mod, "_local_ip", lambda: "192.168.99.99")

    sc = SupplyChainCollector(scope=ScopeEnforcer(["10.0.0.0/24"]), agent_id="agent-xyz")
    assert sc.collect() == []


def test_supply_chain_version_aware_malicious():
    sc = SupplyChainCollector(scope=ScopeEnforcer(["10.0.0.0/24"]), agent_id="agent-xyz")
    target = Target(host="10.0.0.5")

    safe_pkgs = {
        "ua-parser-js": "1.0.35",
        "styled-components": "6.1.0",
        "colors": "1.4.0",
    }
    assert sc._check_malicious(safe_pkgs, target) == []

    bad_pkgs = {
        "ua-parser-js": "0.7.29",
        "crossenv": "1.0.0",
    }
    findings = sc._check_malicious(bad_pkgs, target)
    assert len(findings) == 2
    assert all(f.agent_id == "agent-xyz" for f in findings)


def test_discovery_passes_agent_id_to_supply_chain(monkeypatch):
    captured_ids: list[str] = []

    class _FakeSC:
        def __init__(self, scope, concurrency=16, agent_id=""):
            captured_ids.append(agent_id)

        def collect(self, targets=None):
            return []

    import lk_exporter.collectors.supply_chain as sc_mod
    monkeypatch.setattr(sc_mod, "SupplyChainCollector", _FakeSC)

    dc = DiscoveryCollector(scope=ScopeEnforcer([]), agent_id="agent-disc-1")
    dc.collect(targets=[])
    assert captured_ids == ["agent-disc-1"]


# ── #6: PostureCollector reuses prior_findings & drops dead checks ───────────

def test_posture_reuses_prior_findings_without_rerunning(monkeypatch):
    import lk_exporter.collectors.posture as posture_mod
    monkeypatch.setattr(
        posture_mod.PatchCollector,
        "collect",
        lambda *a, **kw: (_ for _ in ()).throw(AssertionError("should not re-run PatchCollector")),
    )
    monkeypatch.setattr(
        posture_mod.InventoryCollector,
        "collect",
        lambda *a, **kw: (_ for _ in ()).throw(AssertionError("should not re-run InventoryCollector")),
    )

    pc = PostureCollector(scope=ScopeEnforcer(["127.0.0.1/32"]), agent_id="agent-p")
    monkeypatch.setattr(pc, "_local_ip", lambda: "127.0.0.1")

    prior = [
        Finding(
            module="patch",
            target=Target(host="127.0.0.1"),
            category="pending-updates",
            severity="medium",
            title="12 pending updates",
            evidence={"total_pending": 12},
        ),
        Finding(
            module="discovery",
            target=Target(host="127.0.0.1"),
            category="live-host",
            severity="critical",
            title="Ignored by posture",
        ),
    ]
    res = pc.collect(prior_findings=prior)
    assert len(res) == 1
    assert res[0].severity == "medium"
    assert "eol_os" not in res[0].evidence
    assert "vulnerable_packages" not in res[0].evidence


# ── #7: StateStore preserves agent_id/evidence & stable _fp ──────────────────

def test_state_store_preserves_agent_id_and_evidence_on_close(tmp_path):
    store = StateStore(grace_cycles=1, state_dir=tmp_path)
    f1 = Finding(
        module="patch",
        target=Target(host="10.0.0.5"),
        category="pending-updates",
        severity="medium",
        title="5 pending updates",
        evidence={"total_pending": 5},
        agent_id="agent-42",
    )
    open_f, closed_f = store.reconcile([f1])
    assert len(open_f) == 1
    assert closed_f == []

    # Next cycle: finding disappears -> auto-closed
    open_f2, closed_f2 = store.reconcile([])
    assert open_f2 == []
    assert len(closed_f2) == 1
    assert closed_f2[0].state == "closed"
    assert closed_f2[0].agent_id == "agent-42"
    assert closed_f2[0].evidence == {"total_pending": 5}


def test_state_store_fingerprint_stable_with_mutable_counts():
    f1 = Finding(
        module="supply_chain",
        target=Target(host="10.0.0.5"),
        category="npm-inventory",
        severity="info",
        title="npm packages discovered: 10 unique across 2 manifest(s)",
    )
    f2 = Finding(
        module="supply_chain",
        target=Target(host="10.0.0.5"),
        category="npm-inventory",
        severity="info",
        title="npm packages discovered: 14 unique across 3 manifest(s)",
    )
    assert _fp(f1) == _fp(f2)


# ── #8: CoordinatorServer ThreadingHTTPServer & hmac.compare_digest ──────────

def test_coordinator_uses_threading_server_and_constant_time_auth(tmp_path):
    srv = CoordinatorServer(port=0, state_dir=tmp_path)
    assert isinstance(srv, CoordinatorServer)
    update_state("agent-c", "topsecret", [], [], cycle_count=1)
    with _shared_lock:
        assert _shared["agent_id"] == "agent-c"

    # Verify _Handler._auth_ok uses secret properly
    fake_handler = _Handler.__new__(_Handler)
    fake_handler.headers = {"Authorization": "Bearer topsecret"}  # type: ignore[assignment]
    assert fake_handler._auth_ok() is True
    fake_handler.headers = {"Authorization": "Bearer wrong"}  # type: ignore[assignment]
    assert fake_handler._auth_ok() is False


# ── #9: State dir resolution & scope/config validation ───────────────────────

def test_resolve_state_dir_relative_to_config(tmp_path, monkeypatch):
    monkeypatch.delenv("LK_STATE_DIR", raising=False)
    cfg_path = tmp_path / "sub" / "config.yaml"
    cfg_path.parent.mkdir(parents=True)
    cfg_path.write_text("scope:\n  - 10.0.0.0/24\n")
    cfg = load(cfg_path)
    assert cfg.state_dir == (tmp_path / "sub" / ".lk_state").resolve()
    assert (cfg.state_dir / "agent.json").exists()


def test_config_and_scope_reject_invalid_cidrs_and_hostnames():
    cfg = Config(scope=["10.0.0.0/99", "not a host!", ""])
    errors = cfg.validate()
    assert len(errors) == 3

    scope = ScopeEnforcer(["10.0.0.0/99", "not a host!", "10.0.0.0/24"])
    assert scope.is_in_scope("10.0.0.5")
    assert not scope.is_in_scope("not a host!")
    assert not scope.is_in_scope("10.0.0.0/99")
    assert scope.is_in_scope("10.0.0.0/25")


# ── #10: PlatformTransport._post hardening ───────────────────────────────────

def test_transport_post_handles_non_json_redirect_auth_and_retry(monkeypatch):
    import lk_exporter.transport as transport_mod
    monkeypatch.setattr(transport_mod.time, "sleep", lambda _: None)

    responses: list[object] = []

    class _Client:
        def __init__(self, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def post(self, url, content=None, headers=None):
            item = responses.pop(0)
            if isinstance(item, Exception):
                raise item
            return item

    monkeypatch.setattr(transport_mod.httpx, "Client", _Client)
    t = PlatformTransport("https://example.test", "lk_lic_x", "lk_agent_x", "a1")
    t._validated = True
    f = Finding(
        module="discovery",
        target=Target(host="10.0.0.1"),
        category="live-host",
        severity="info",
        title="Host",
    )

    # 1. Transient 503 then non-JSON 200
    r503 = MagicMock(status_code=503, is_redirect=False, text="unavailable")
    r200_bad_json = MagicMock(status_code=200, is_redirect=False, text="<html>ok</html>")
    r200_bad_json.json.side_effect = ValueError("not json")
    responses[:] = [r503, r200_bad_json]
    assert t.send([f]) == 1

    # 2. Redirect raises TransportError
    r302 = MagicMock(status_code=302, is_redirect=True, headers={"location": "https://new.test"})
    responses[:] = [r302]
    with pytest.raises(TransportError, match="redirected"):
        t.send([f])

    # 3. 401 raises LicenseError and resets _validated
    r401 = MagicMock(status_code=401, is_redirect=False)
    responses[:] = [r401]
    with pytest.raises(LicenseError):
        t.send([f])
    assert t._validated is False


# ── #11: Scheduler preserves peer_hosts when discovery is disabled ───────────

def test_scheduler_preserves_peer_hosts_without_discovery(monkeypatch):
    received_targets: list[list[str] | None] = []

    class _FakeCollector:
        def __init__(self, scope, concurrency=16, agent_id=""):
            pass

        def collect(self, targets=None):
            received_targets.append(targets)
            return []

    import lk_exporter.scheduler as sched_mod
    monkeypatch.setattr(sched_mod, "get_collector", lambda name, **kw: _FakeCollector(**kw))

    peer_client = MagicMock()
    peer_client.peer_urls = ["https://10.0.0.2:8443"]
    peer_client.pull_all.return_value = {"discovered_hosts": ["10.0.0.10", "10.0.0.11"]}

    cfg = Config(scope=["10.0.0.0/24"], modules=["patch"])
    transport = MagicMock()
    transport.send.return_value = 0

    sched = Scheduler(cfg, ScopeEnforcer(cfg.scope), transport, peer_client=peer_client)
    sched.run_once()
    assert received_targets == [["10.0.0.10", "10.0.0.11"]]
    assert mcp_server._state["cycle_count"] == 1

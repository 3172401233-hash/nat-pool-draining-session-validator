from __future__ import annotations

import argparse
import json
import random
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from .baseline import run_naive_campaign
from .cluster import SafeNatCluster
from .model import Action, NatConfig, Packet
from .performance import benchmark_setup
from .scenario import NEW_POOL_IPS, OLD_POOL_IPS, generate_plan


CAMPAIGN_CONFIG = NatConfig(
    reclaim_guard_ms=2_000,
    tombstone_ttl_ms=6_000,
    sync_delay_max_ms=250,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_REPORT = REPO_ROOT / "artifacts" / "nat-pool-draining-report.json"


@dataclass
class FlowTracker:
    flow_id: str
    expected_packets: int = 0
    correct_packets: int = 0
    misdeliveries: int = 0
    resets: int = 0
    release_blocked: int = 0
    failures: List[str] = field(default_factory=list)
    retained: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return {
            "flow_id": self.flow_id,
            "expected_packets": self.expected_packets,
            "correct_packets": self.correct_packets,
            "misdeliveries": self.misdeliveries,
            "resets": self.resets,
            "release_blocked": self.release_blocked,
            "failures": list(self.failures),
            "retained": self.retained,
        }


def verify_cluster_invariants(cluster: SafeNatCluster) -> List[str]:
    problems: List[str] = []
    store = cluster.store
    for endpoint, binding in store.bindings.items():
        if binding.key != endpoint:
            problems.append(f"binding dict key mismatch: {endpoint.key()}")
        session = store.get_session(binding.session_id)
        if session is None:
            problems.append(f"binding {binding.binding_id} has missing session")
            continue
        if session.endpoint != endpoint:
            problems.append(f"session {session.session_id} endpoint mismatch")
        if store.sessions_by_return.get(session.return_tuple) != session.session_id:
            problems.append(f"return index mismatch for {session.session_id}")
    for endpoint, reclaim in store.reclaims.items():
        if reclaim.key != endpoint:
            problems.append(f"reclaim dict key mismatch: {endpoint.key()}")
        if store.get_session(reclaim.session_id) is None:
            problems.append(f"reclaim references missing session {reclaim.session_id}")
    budget = store.budget
    if budget.entries > budget.max_entries:
        problems.append("table entry budget exceeded")
    if budget.bytes_used > budget.max_bytes:
        problems.append("table byte budget exceeded")
    if cluster.sync.backlog_size() > cluster.config.max_sync_backlog:
        problems.append("sync backlog cap exceeded at final state")
    if len(store.reclaims) > cluster.config.max_pending_reclaims:
        problems.append("pending reclaim cap exceeded")
    return problems


def _record_decision(
    tracker: FlowTracker,
    decision,
    expected_flow_id: str,
    now: int,
    label: str,
) -> None:
    if decision.ok and decision.matched_session_id == expected_flow_id:
        tracker.correct_packets += 1
        if decision.reset_sent:
            tracker.resets += 1
            tracker.failures.append(f"unexpected-reset@{now}:{label}")
        return
    detail = decision.reason or decision.action
    tracker.failures.append(
        f"{label}@{now}:expected={expected_flow_id},"
        f"matched={decision.matched_session_id},reason={detail}"
    )
    if decision.matched_session_id and decision.matched_session_id != expected_flow_id:
        tracker.misdeliveries += 1
    if decision.reset_sent:
        tracker.resets += 1


def run_safe_campaign(plan, config: Optional[NatConfig] = None) -> Dict[str, Any]:
    config = config or CAMPAIGN_CONFIG
    cluster = SafeNatCluster(
        config=config,
        rng=random.Random(plan.seed + 101),
    )
    trackers = {flow.flow_id: FlowTracker(flow.flow_id) for flow in plan.flows}
    safety_failures: List[str] = []
    checks: List[Dict[str, Any]] = []

    for flow in plan.flows:
        cluster.register_session(
            session_id=flow.flow_id,
            client_tuple=flow.client_tuple,
            external_tuple=flow.external_tuple,
            owner_gateway="gw-a",
            now=0,
            pool_generation=1,
            delay_ms=cluster.rng.randint(10, 180),
        )

    def step(now: int) -> None:
        cluster.pump_sync(now)
        cluster.tick(now)
        cluster.pump_sync(now)

    blocked_reuse_attempts = 0
    total_reuse_attempts = 0
    closed_reuse_successes = 0
    old_pool_reuse_blocked = 0
    premature_releases_blocked = 0
    stale_arbitrations_alive = 0
    new_connections_ok = 0
    new_connections_failed = 0
    migrated_count = 0

    for item in plan.timeline:
        now = item.time_ms
        step(now)

        if item.kind == "packet" and item.packet is not None:
            planned = item.packet
            packet = Packet(
                packet_id=f"planned-{planned.flow_id}-{planned.time_ms}-{planned.kind}",
                direction=planned.direction,
                tuple=planned.tuple_value,
                now=planned.time_ms,
                flags="ACK" if planned.direction == "return" else "PSH,ACK",
                seq=planned.seq,
                ingress_gateway=planned.gateway_id,
                note=planned.kind,
            )
            tracker = trackers[planned.flow_id]
            tracker.expected_packets += 1
            decision = cluster.handle_packet(packet, packet.ingress_gateway)
            _record_decision(
                tracker, decision, planned.flow_id, now, planned.kind
            )

        elif item.kind == "connection" and item.connection is not None:
            connection = item.connection
            decision = cluster.handle_packet(connection.packet, connection.gateway_id)
            if decision.ok and decision.action == Action.ALLOCATED.value:
                new_connections_ok += 1
            else:
                new_connections_failed += 1
                safety_failures.append(
                    f"new-connection-failed@{now}:{decision.reason}"
                )

        elif item.kind == "fault" and item.fault is not None:
            fault = item.fault
            kind = fault.kind
            if kind == "rollout_start":
                cluster.rotation_started_at = now
                migrated = cluster.migrate_all(
                    "gw-a",
                    "gw-b",
                    now,
                    special_session_id="long-00042",
                    special_delay_ms=config.special_sync_delay_ms,
                )
                migrated_count = len(migrated)
                missing_long_flows = [
                    flow.flow_id
                    for flow in plan.flows
                    if flow.flow_id not in migrated
                ]
                if missing_long_flows:
                    safety_failures.append(
                        "rollout missed long flows: "
                        f"{missing_long_flows[:10]} (migrated={migrated_count})"
                    )

            elif kind == "pool_shrink":
                cluster.apply_pool_generation(NEW_POOL_IPS, 2, now)

            elif kind == "ha_fence":
                if fault.gateway_id:
                    cluster.fence_gateway(fault.gateway_id, True)

            elif kind == "restart_gateway":
                if fault.gateway_id:
                    cluster.restart_gateway(fault.gateway_id, "fixed-v1.9", now)

            elif kind == "stale_liveness":
                assert fault.flow_id and fault.gateway_id
                arbitration = cluster.report_liveness(
                    fault.gateway_id,
                    fault.flow_id,
                    now,
                    False,
                    fault.reason,
                    config.legacy_idle_timeout_ms,
                )
                release = cluster.request_release(
                    fault.flow_id, fault.gateway_id, now, fault.reason
                )
                if arbitration.alive:
                    stale_arbitrations_alive += 1
                if (
                    release.action == Action.BLOCKED.value
                    and "liveness_arbitration" in release.reason
                ):
                    premature_releases_blocked += 1
                    trackers[fault.flow_id].release_blocked += 1
                else:
                    safety_failures.append(
                        f"premature release accepted for {fault.flow_id}@{now}"
                    )

            elif kind == "alive_liveness":
                assert fault.flow_id and fault.gateway_id
                cluster.report_liveness(
                    fault.gateway_id,
                    fault.flow_id,
                    now,
                    True,
                    fault.reason,
                    80,
                )

            elif kind == "reuse_attempt":
                assert fault.endpoint and fault.new_client_tuple
                total_reuse_attempts += 1
                packet = Packet(
                    packet_id=f"reuse-attempt-{fault.flow_id}-{now}",
                    direction="out",
                    tuple=fault.new_client_tuple,
                    now=now,
                    flags="SYN",
                    ingress_gateway=fault.gateway_id or "gw-a",
                )
                decision = cluster.attempt_endpoint_reuse(
                    fault.endpoint, packet, fault.gateway_id or "gw-a", now
                )
                if decision.action == Action.BLOCKED.value:
                    blocked_reuse_attempts += 1
                else:
                    safety_failures.append(
                        f"active endpoint reused for {fault.flow_id}@{now}"
                    )

            elif kind == "late_return":
                assert fault.tuple_value and fault.flow_id
                tracker = trackers[fault.flow_id]
                tracker.expected_packets += 1
                packet = Packet(
                    packet_id=f"late-return-{fault.flow_id}-{now}",
                    direction="return",
                    tuple=fault.tuple_value,
                    now=now,
                    flags="ACK",
                    seq=fault.seq,
                    ingress_gateway=fault.gateway_id or "gw-a",
                )
                decision = cluster.handle_packet(
                    packet, fault.gateway_id or "gw-a"
                )
                _record_decision(
                    tracker, decision, fault.flow_id, now, "late_return"
                )

            elif kind == "close_flow":
                assert fault.flow_id
                cluster.close_session(fault.flow_id, now, fault.reason or "fin")

            elif kind == "reuse_closed":
                assert fault.endpoint and fault.new_client_tuple and fault.flow_id
                packet = Packet(
                    packet_id=f"reuse-closed-{fault.flow_id}-{now}",
                    direction="out",
                    tuple=fault.new_client_tuple,
                    now=now,
                    flags="SYN",
                    ingress_gateway=fault.gateway_id or "gw-b",
                )
                decision = cluster.attempt_endpoint_reuse(
                    fault.endpoint, packet, fault.gateway_id or "gw-b", now
                )
                if (
                    decision.ok
                    and decision.endpoint == fault.endpoint
                    and decision.generation == 2
                ):
                    closed_reuse_successes += 1
                else:
                    safety_failures.append(
                        f"guarded reuse failed for closed {fault.flow_id}@{now}: "
                        f"{decision.action}:{decision.reason}"
                    )

            elif kind == "reuse_old_pool":
                assert fault.endpoint and fault.new_client_tuple
                packet = Packet(
                    packet_id=f"reuse-old-pool-{fault.flow_id}-{now}",
                    direction="out",
                    tuple=fault.new_client_tuple,
                    now=now,
                    flags="SYN",
                    ingress_gateway=fault.gateway_id or "gw-b",
                )
                decision = cluster.attempt_endpoint_reuse(
                    fault.endpoint, packet, fault.gateway_id or "gw-b", now
                )
                if decision.action == Action.BLOCKED.value:
                    old_pool_reuse_blocked += 1
                else:
                    safety_failures.append(
                        f"old pool address allocated to new session@{now}"
                    )

        cluster.pump_sync(now)
        cluster.mark_rotation_converged(now)

    for now in range(plan.duration_ms + 100, 31_001, plan.tick_ms):
        step(now)
        cluster.mark_rotation_converged(now)
        cluster.mark_converged(now)

    problems = verify_cluster_invariants(cluster)
    safety_failures.extend(problems)

    flow_reports: Dict[str, Dict[str, Any]] = {}
    denominator = 0
    retained = 0
    total_expected = 0
    total_correct = 0
    total_misdelivery = 0
    total_resets = 0
    for flow in plan.flows:
        tracker = trackers[flow.flow_id]
        tracker.retained = (
            tracker.misdeliveries == 0
            and tracker.resets == 0
            and not tracker.failures
            and tracker.correct_packets >= tracker.expected_packets
        )
        total_expected += tracker.expected_packets
        total_correct += tracker.correct_packets
        total_misdelivery += tracker.misdeliveries
        total_resets += tracker.resets
        flow_reports[flow.flow_id] = tracker.to_dict()
        if flow.close_at_ms is None:
            denominator += 1
            if tracker.retained:
                retained += 1

    metrics = cluster.metrics_dict()
    sync_backlog_high = int(cluster.metrics.high_water.get("sync_backlog", 0))
    pending_reclaim_high = int(
        cluster.metrics.high_water.get("pending_reclaims", metrics.get("pending_reclaims", 0))
    )
    convergence_elapsed = (
        cluster.rotation_converged_at - cluster.rotation_started_at
        if cluster.rotation_converged_at is not None
        and cluster.rotation_started_at is not None
        else None
    )
    old_pool_generation2_bindings = sum(
        1
        for binding in cluster.store.bindings.values()
        if binding.pool_generation >= 2 and binding.key.ip in OLD_POOL_IPS
    )
    asymmetric_recovered = int(metrics.get("asymmetric_return_recovered", 0))

    def check(name: str, ok: bool, actual: Any, limit: Any = None) -> None:
        checks.append(
            {"name": name, "ok": bool(ok), "actual": actual, "limit": limit}
        )

    retention = retained / denominator if denominator else 1.0
    check("zero_misdelivery", total_misdelivery == 0, total_misdelivery, 0)
    check("zero_unexpected_reset", total_resets == 0, total_resets, 0)
    check(
        "long_connection_retention",
        retention >= config.retention_min,
        round(retention, 6),
        config.retention_min,
    )
    check(
        "rotation_convergence_within_30s",
        convergence_elapsed is not None
        and convergence_elapsed <= config.convergence_deadline_ms,
        convergence_elapsed,
        config.convergence_deadline_ms,
    )
    check(
        "active_endpoint_reuse_attempts_blocked",
        blocked_reuse_attempts == total_reuse_attempts and total_reuse_attempts > 0,
        {"blocked": blocked_reuse_attempts, "total": total_reuse_attempts},
        "all",
    )
    check(
        "premature_release_arbitrated",
        premature_releases_blocked == len([f for f in plan.flows if f.stale_candidate])
        and stale_arbitrations_alive == premature_releases_blocked,
        {
            "blocked": premature_releases_blocked,
            "arbiter_alive": stale_arbitrations_alive,
            "stale_candidates": len([f for f in plan.flows if f.stale_candidate]),
        },
        "all",
    )
    check("guarded_closed_endpoint_reuse", closed_reuse_successes >= 1, closed_reuse_successes, 1)
    check("old_pool_blocked_for_new_sessions", old_pool_reuse_blocked >= 1 and old_pool_generation2_bindings == 0, {
        "blocked_attempts": old_pool_reuse_blocked,
        "generation2_old_pool_bindings": old_pool_generation2_bindings,
    }, "0 new old-pool bindings")
    check(
        "sync_backlog_under_fixed_cap",
        sync_backlog_high <= config.max_sync_backlog,
        sync_backlog_high,
        config.max_sync_backlog,
    )
    check(
        "pending_reclaim_under_fixed_cap",
        pending_reclaim_high <= config.max_pending_reclaims,
        pending_reclaim_high,
        config.max_pending_reclaims,
    )
    check(
        "table_entries_under_fixed_cap",
        int(metrics.get("high_table_entries", cluster.store.budget.high_entries))
        <= config.max_table_entries,
        metrics.get("high_table_entries", cluster.store.budget.high_entries),
        config.max_table_entries,
    )
    check(
        "table_bytes_under_fixed_cap",
        int(metrics.get("high_table_bytes", cluster.store.budget.high_bytes))
        <= config.max_table_bytes,
        metrics.get("high_table_bytes", cluster.store.budget.high_bytes),
        config.max_table_bytes,
    )
    check("asymmetric_returns_recovered", asymmetric_recovered > 0, asymmetric_recovered, ">0")
    check("new_connections_allocated", new_connections_failed == 0 and new_connections_ok > 0, {
        "ok": new_connections_ok,
        "failed": new_connections_failed,
    }, "0 failed")
    check("cluster_invariants", not safety_failures, safety_failures[:10], [])

    passed = all(item["ok"] for item in checks) and not safety_failures
    return {
        "mode": "safe-fencing-draining",
        "seed": plan.seed,
        "passed": passed,
        "checks": checks,
        "safety_failures": safety_failures,
        "retention": round(retention, 6),
        "retained_sessions": retained,
        "retention_denominator": denominator,
        "expected_packets": total_expected,
        "correct_packets": total_correct,
        "packet_accuracy": round(total_correct / total_expected, 6) if total_expected else 1.0,
        "misdeliveries": total_misdelivery,
        "resets": total_resets,
        "convergence_started_at_ms": cluster.rotation_started_at,
        "converged_at_ms": cluster.rotation_converged_at,
        "full_idle_converged_at_ms": cluster.converged_at,
        "convergence_elapsed_ms": convergence_elapsed,
        "blocked_reuse_attempts": blocked_reuse_attempts,
        "total_reuse_attempts": total_reuse_attempts,
        "closed_reuse_successes": closed_reuse_successes,
        "old_pool_reuse_blocked": old_pool_reuse_blocked,
        "premature_releases_blocked": premature_releases_blocked,
        "asymmetric_return_recovered": asymmetric_recovered,
        "new_connections_ok": new_connections_ok,
        "new_connections_failed": new_connections_failed,
        "sync_backlog_high": sync_backlog_high,
        "pending_reclaim_high": pending_reclaim_high,
        "table_entries_high": int(metrics.get("high_table_entries", 0)),
        "table_bytes_high": int(metrics.get("high_table_bytes", 0)),
        "limits": {
            "convergence_deadline_ms": config.convergence_deadline_ms,
            "retention_min": config.retention_min,
            "max_sync_backlog": config.max_sync_backlog,
            "max_pending_reclaims": config.max_pending_reclaims,
            "max_table_entries": config.max_table_entries,
            "max_table_bytes": config.max_table_bytes,
        },
        "metrics": metrics,
        "flow_results": flow_reports,
    }


def run_campaign(
    seed: int = 20261209,
    long_session_count: int = 240,
    new_connection_count: int = 300,
    config: Optional[NatConfig] = None,
    include_naive: bool = True,
) -> Dict[str, Any]:
    plan = generate_plan(
        seed=seed,
        long_session_count=long_session_count,
        new_connection_count=new_connection_count,
    )
    safe = run_safe_campaign(plan, config)
    naive = run_naive_campaign(plan) if include_naive else None
    return {"seed": seed, "safe": safe, "naive": naive}


def _compact_seed_report(campaign: Dict[str, Any]) -> Dict[str, Any]:
    safe = campaign["safe"]
    naive = campaign.get("naive") or {}
    return {
        "seed": campaign["seed"],
        "safe_passed": safe["passed"],
        "safe_retention": safe["retention"],
        "safe_packet_accuracy": safe["packet_accuracy"],
        "safe_misdeliveries": safe["misdeliveries"],
        "safe_resets": safe["resets"],
        "convergence_elapsed_ms": safe["convergence_elapsed_ms"],
        "sync_backlog_high": safe["sync_backlog_high"],
        "pending_reclaim_high": safe["pending_reclaim_high"],
        "table_entries_high": safe["table_entries_high"],
        "table_bytes_high": safe["table_bytes_high"],
        "asymmetric_return_recovered": safe["asymmetric_return_recovered"],
        "checks": [
            {"name": check["name"], "ok": check["ok"], "actual": check["actual"]}
            for check in safe["checks"]
        ],
        "naive": {
            "retention": naive.get("retention"),
            "packet_accuracy": naive.get("packet_accuracy"),
            "misdeliveries": naive.get("misdeliveries"),
            "resets": naive.get("resets"),
            "premature_releases": naive.get("premature_releases"),
            "endpoint_reuses": naive.get("endpoint_reuses"),
            "old_pool_reuse_count": naive.get("old_pool_reuse_count"),
        },
    }


def run_acceptance(
    quick: bool = False,
    seed_count: Optional[int] = None,
    report_path: Optional[Path] = None,
    write_report: bool = True,
) -> Dict[str, Any]:
    if quick:
        seeds = [20261209]
        long_count = 80
        new_count = 120
        benchmark_samples = 1_200
    else:
        seed_count = seed_count or 4
        seeds = [20261209, 76307, 424242, 31337][:seed_count]
        long_count = 240
        new_count = 300
        benchmark_samples = 4_000

    p99 = benchmark_setup(samples=benchmark_samples)
    seed_reports: List[Dict[str, Any]] = []
    for seed in seeds:
        campaign = run_campaign(
            seed=seed,
            long_session_count=long_count,
            new_connection_count=new_count,
        )
        seed_reports.append(_compact_seed_report(campaign))

    safe_passed = all(report["safe_passed"] for report in seed_reports)
    min_retention = min(report["safe_retention"] for report in seed_reports)
    max_convergence = max(
        report["convergence_elapsed_ms"] or 0 for report in seed_reports
    )
    max_sync_backlog = max(report["sync_backlog_high"] for report in seed_reports)
    max_pending_reclaims = max(
        report["pending_reclaim_high"] for report in seed_reports
    )
    max_table_entries = max(report["table_entries_high"] for report in seed_reports)
    max_table_bytes = max(report["table_bytes_high"] for report in seed_reports)

    gates = {
        "safe_campaigns_passed": safe_passed,
        "minimum_long_connection_retention": min_retention,
        "retention_threshold": CAMPAIGN_CONFIG.retention_min,
        "retention_gate_passed": min_retention >= CAMPAIGN_CONFIG.retention_min,
        "maximum_convergence_elapsed_ms": max_convergence,
        "convergence_deadline_ms": CAMPAIGN_CONFIG.convergence_deadline_ms,
        "convergence_gate_passed": max_convergence
        <= CAMPAIGN_CONFIG.convergence_deadline_ms,
        "p99_overhead_ratio": p99["p99_overhead_ratio"],
        "p99_overhead_limit_ratio": p99["limit_ratio"],
        "p99_gate_passed": bool(p99["passed"]),
        "max_sync_backlog_high": max_sync_backlog,
        "sync_backlog_cap": CAMPAIGN_CONFIG.max_sync_backlog,
        "sync_backlog_gate_passed": max_sync_backlog
        <= CAMPAIGN_CONFIG.max_sync_backlog,
        "max_pending_reclaim_high": max_pending_reclaims,
        "pending_reclaim_cap": CAMPAIGN_CONFIG.max_pending_reclaims,
        "pending_reclaim_gate_passed": max_pending_reclaims
        <= CAMPAIGN_CONFIG.max_pending_reclaims,
        "max_table_entries_high": max_table_entries,
        "table_entries_cap": CAMPAIGN_CONFIG.max_table_entries,
        "table_entries_gate_passed": max_table_entries
        <= CAMPAIGN_CONFIG.max_table_entries,
        "max_table_bytes_high": max_table_bytes,
        "table_bytes_cap": CAMPAIGN_CONFIG.max_table_bytes,
        "table_bytes_gate_passed": max_table_bytes
        <= CAMPAIGN_CONFIG.max_table_bytes,
    }
    passed = all(
        value
        for key, value in gates.items()
        if key.endswith("_gate_passed") or key == "safe_campaigns_passed"
    )

    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "task": "nat-pool-draining-session-validator",
        "description": (
            "Deterministic offline validation of unique external endpoint "
            "bindings, fenced migration, pool draining, bounded sync/reclaim "
            "state, long-connection retention and setup P99 overhead."
        ),
        "quick": quick,
        "workload": {
            "seeds": seeds,
            "long_sessions_per_seed": long_count,
            "new_connections_per_seed": new_count,
            "duration_ms": 30_000,
        },
        "p99_benchmark": p99,
        "gates": gates,
        "seed_reports": seed_reports,
        "passed": passed,
    }

    if write_report:
        path = report_path or DEFAULT_REPORT
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
        result_path = path.parent / "result.json"
        result_path.write_text(
            json.dumps(
                {
                    "passed": passed,
                    "quick": quick,
                    "gates": gates,
                    "report": str(path),
                    "generated_at": report["generated_at"],
                },
                ensure_ascii=False,
                indent=2,
            ),
            encoding="utf-8",
        )
    return report


def print_summary(report: Dict[str, Any]) -> None:
    gates = report["gates"]
    print("NAT pool draining session validator")
    print(f"  mode: {'quick' if report['quick'] else 'full'}")
    print(f"  seeds: {', '.join(map(str, report['workload']['seeds']))}")
    for name, value in gates.items():
        if name.endswith("_gate_passed") or name == "safe_campaigns_passed":
            print(f"  [{'PASS' if value else 'FAIL'}] {name}={value}")
    p99 = report["p99_benchmark"]
    print(
        "  P99 modeled setup: "
        f"baseline={p99['baseline_p99_model_us']}us "
        f"safe={p99['safe_p99_model_us']}us "
        f"overhead={p99['p99_overhead_percent']}%"
    )
    for seed_report in report["seed_reports"]:
        safe = seed_report
        naive = seed_report["naive"]
        print(
            f"  seed={seed_report['seed']} safe_retention={safe['safe_retention']:.4f} "
            f"misdeliveries={safe['safe_misdeliveries']} "
            f"resets={safe['safe_resets']} convergence={safe['convergence_elapsed_ms']}ms "
            f"backlog_high={safe['sync_backlog_high']} "
            f"reclaim_high={safe['pending_reclaim_high']} "
            f"naive_retention={naive.get('retention'):.4f} "
            f"naive_misdeliveries={naive.get('misdeliveries')} "
            f"naive_resets={naive.get('resets')}"
        )
    print(f"  overall: {'PASS' if report['passed'] else 'FAIL'}")


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate NAT pool draining, migration fencing and session safety."
    )
    parser.add_argument("--quick", action="store_true", help="run one small deterministic campaign")
    parser.add_argument("--seed-count", type=int, default=None, help="full-mode seed count (default 4)")
    parser.add_argument("--report-path", type=Path, default=None)
    parser.add_argument("--no-write-report", action="store_true")
    args = parser.parse_args(argv)
    report = run_acceptance(
        quick=args.quick,
        seed_count=args.seed_count,
        report_path=args.report_path,
        write_report=not args.no_write_report,
    )
    print_summary(report)
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional

from .bounded import Metrics
from .model import EndpointKey
from .scenario import CampaignPlan, FaultEvent, PlannedPacket, TimelineItem


@dataclass
class FlowRunResult:
    flow_id: str
    expected_packets: int = 0
    correct_packets: int = 0
    failures: List[str] = field(default_factory=list)
    misdeliveries: int = 0
    resets: int = 0
    early_release: bool = False
    collision_reuse: bool = False
    retained: bool = True

    def to_dict(self) -> dict:
        return {
            "flow_id": self.flow_id,
            "expected_packets": self.expected_packets,
            "correct_packets": self.correct_packets,
            "failures": list(self.failures),
            "misdeliveries": self.misdeliveries,
            "resets": self.resets,
            "early_release": self.early_release,
            "collision_reuse": self.collision_reuse,
            "retained": self.retained,
        }


class NaiveNatPlane:
    """Last-writer-wins NAT plane matching the reported failure mode."""

    def __init__(self, plan: CampaignPlan) -> None:
        self.plan = plan
        self.metrics = Metrics()
        self.endpoint_owner: Dict[EndpointKey, str] = {}
        self.gateway_sessions: Dict[str, Dict[str, object]] = {
            gateway_id: {} for gateway_id in ("gw-a", "gw-b")
        }
        self.collisions: Dict[str, dict] = {}
        self.results: Dict[str, FlowRunResult] = {
            flow.flow_id: FlowRunResult(flow.flow_id) for flow in plan.flows
        }
        self.old_pool_reuse_count = 0
        self.new_connections = 0
        self.primary_gateway = "gw-a"
        self.fenced: Dict[str, bool] = {"gw-a": False, "gw-b": False}
        for flow in plan.flows:
            self.endpoint_owner[flow.endpoint] = flow.flow_id
            self.gateway_sessions["gw-a"][flow.flow_id] = flow
            self.gateway_sessions["gw-b"][flow.flow_id] = flow
            self.results[flow.flow_id].expected_packets += sum(
                1 for packet in plan.packets if packet.flow_id == flow.flow_id
            )
            self.results[flow.flow_id].expected_packets += sum(
                1
                for fault in plan.faults
                if fault.kind == "late_return" and fault.flow_id == flow.flow_id
            )

    def release_flow(self, flow_id: str, gateway_id: str, reason: str) -> None:
        flow = self.plan.flow(flow_id)
        self.gateway_sessions[gateway_id].pop(flow_id, None)
        self.endpoint_owner.pop(flow.endpoint, None)
        result = self.results[flow_id]
        result.early_release = True
        self.metrics.inc("naive_premature_releases")
        self.metrics.inc(f"naive_release_{reason}")

    def reuse_endpoint(
        self, fault: FaultEvent, collision_id: str
    ) -> None:
        assert fault.endpoint is not None and fault.new_client_tuple is not None
        self.collisions[collision_id] = {
            "collision_id": collision_id,
            "flow_id": fault.flow_id,
            "endpoint": fault.endpoint,
            "client_tuple": fault.new_client_tuple,
            "return_tuple": fault.tuple_value,
        }
        self.endpoint_owner[fault.endpoint] = collision_id
        if fault.endpoint.ip in {"203.0.113.10", "203.0.113.11"}:
            self.old_pool_reuse_count += 1
            self.metrics.inc("naive_old_pool_address_reused")
        result = self.results[fault.flow_id or ""]
        result.collision_reuse = True
        self.metrics.inc("naive_endpoint_reused_without_guard")

    def handle_planned_packet(self, packet: PlannedPacket) -> None:
        result = self.results[packet.flow_id]
        flow = self.plan.flow(packet.flow_id)
        if packet.direction == "out":
            if packet.flow_id in self.gateway_sessions.get(packet.gateway_id, {}):
                result.correct_packets += 1
                self.metrics.inc("naive_outbound_correct")
            else:
                result.failures.append(
                    f"outbound-missing-local-context@{packet.time_ms}:{packet.gateway_id}"
                )
                self.metrics.inc("naive_outbound_missing")
            return

        key = EndpointKey.from_return_destination(packet.tuple_value)
        owner = self.endpoint_owner.get(key)
        local_present = packet.flow_id in self.gateway_sessions.get(
            packet.gateway_id, {}
        )
        if owner and owner.startswith("collision-"):
            result.misdeliveries += 1
            result.failures.append(
                f"return-misdelivered-to-{owner}@{packet.time_ms}:{packet.gateway_id}"
            )
            self.metrics.inc("naive_misdeliveries")
            if packet.seq >= 700_000:
                result.resets += 1
                self.metrics.inc("naive_resets")
            return
        if owner == packet.flow_id and local_present:
            result.correct_packets += 1
            self.metrics.inc("naive_return_correct")
            return
        if not local_present:
            result.failures.append(
                f"return-conntrack-expired@{packet.time_ms}:{packet.gateway_id}"
            )
            self.metrics.inc("naive_return_expired_dropped")
            return
        # A stale local replica can still deliver its old flow even though the
        # last-writer map moved; this is counted as correct for that packet.
        result.correct_packets += 1
        self.metrics.inc("naive_return_stale_local_correct")

    def handle_late_return(self, fault: FaultEvent) -> None:
        assert fault.tuple_value is not None and fault.gateway_id is not None
        result = self.results[fault.flow_id or ""]
        key = EndpointKey.from_return_destination(fault.tuple_value)
        owner = self.endpoint_owner.get(key)
        gateway_id = fault.gateway_id
        local_present = fault.flow_id in self.gateway_sessions.get(gateway_id, {})
        if owner and owner.startswith("collision-"):
            result.misdeliveries += 1
            result.failures.append(
                f"late-return-misdelivered-to-{owner}@{fault.time_ms}:{gateway_id}"
            )
            self.metrics.inc("naive_misdeliveries")
            if fault.seq >= 700_000:
                result.resets += 1
                self.metrics.inc("naive_resets")
            return
        if owner == fault.flow_id and local_present:
            result.correct_packets += 1
            self.metrics.inc("naive_late_return_correct")
            return
        if not local_present:
            result.failures.append(
                f"late-return-context-missing@{fault.time_ms}:{gateway_id}"
            )
            self.metrics.inc("naive_late_return_dropped")

    def handle_fault(self, fault: FaultEvent) -> None:
        if fault.kind == "rollout_start":
            self.primary_gateway = "gw-b"
            self.metrics.inc("naive_rollout_without_session_protocol")
        elif fault.kind == "pool_shrink":
            self.metrics.inc("naive_pool_shrink_without_generation_fence")
        elif fault.kind == "ha_fence":
            if fault.gateway_id:
                self.fenced[fault.gateway_id] = True
        elif fault.kind == "restart_gateway":
            if fault.gateway_id:
                self.gateway_sessions[fault.gateway_id].clear()
                self.fenced[fault.gateway_id] = False
                self.metrics.inc("naive_gateway_restart_clears_local_table")
        elif fault.kind == "stale_liveness":
            assert fault.flow_id and fault.gateway_id
            self.release_flow(fault.flow_id, fault.gateway_id, "aggressive_ttl")
        elif fault.kind == "alive_liveness":
            self.metrics.inc("naive_conflicting_liveness_ignored")
        elif fault.kind in {"reuse_attempt", "reuse_closed"}:
            collision_id = f"collision-{fault.flow_id}-{fault.time_ms}"
            self.reuse_endpoint(fault, collision_id)
        elif fault.kind == "close_flow":
            assert fault.flow_id and fault.gateway_id
            self.release_flow(fault.flow_id, fault.gateway_id, "graceful_fin")
        elif fault.kind == "late_return":
            self.handle_late_return(fault)

    def handle_new_connection(self, connection) -> None:
        self.new_connections += 1
        tuple_value = connection.packet.tuple
        key = EndpointKey(
            tuple_value.protocol, "203.0.113.12", 42_000 + self.new_connections
        )
        self.endpoint_owner.setdefault(key, f"naive-new-{self.new_connections}")
        self.metrics.inc("naive_new_connections")

    def finish(self) -> Dict[str, object]:
        denominator = 0
        retained = 0
        for flow in self.plan.flows:
            result = self.results[flow.flow_id]
            if flow.close_at_ms is not None:
                result.retained = True
                continue
            denominator += 1
            result.retained = (
                result.misdeliveries == 0
                and result.resets == 0
                and not result.failures
            )
            if result.retained:
                retained += 1
        total_packets = sum(result.expected_packets for result in self.results.values())
        correct_packets = sum(result.correct_packets for result in self.results.values())
        return {
            "mode": "naive-last-writer",
            "long_session_count": len(self.plan.flows),
            "retention_denominator": denominator,
            "retained_sessions": retained,
            "retention": retained / denominator if denominator else 1.0,
            "expected_packets": total_packets,
            "correct_packets": correct_packets,
            "packet_accuracy": correct_packets / total_packets if total_packets else 1.0,
            "misdeliveries": self.metrics.counters.get("naive_misdeliveries", 0),
            "resets": self.metrics.counters.get("naive_resets", 0),
            "premature_releases": self.metrics.counters.get("naive_premature_releases", 0),
            "endpoint_reuses": self.metrics.counters.get(
                "naive_endpoint_reused_without_guard", 0
            ),
            "old_pool_reuse_count": self.old_pool_reuse_count,
            "new_connections": self.new_connections,
            "metrics": self.metrics.as_dict(),
            "flows": {
                flow_id: result.to_dict()
                for flow_id, result in sorted(self.results.items())
            },
        }


def run_naive_campaign(plan: CampaignPlan) -> Dict[str, object]:
    plane = NaiveNatPlane(plan)
    for item in plan.timeline:
        if item.kind == "packet" and item.packet is not None:
            plane.handle_planned_packet(item.packet)
        elif item.kind == "fault" and item.fault is not None:
            plane.handle_fault(item.fault)
        elif item.kind == "connection" and item.connection is not None:
            plane.handle_new_connection(item.connection)
    return plane.finish()

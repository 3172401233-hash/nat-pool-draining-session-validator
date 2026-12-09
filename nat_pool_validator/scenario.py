from __future__ import annotations

import random
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from .model import EndpointKey, Packet, Tuple5


OLD_POOL_IPS = ["203.0.113.10", "203.0.113.11"]
NEW_POOL_IPS = ["203.0.113.12", "203.0.113.13"]
ALL_POOL_IPS = OLD_POOL_IPS + NEW_POOL_IPS


@dataclass
class PlannedPacket:
    time_ms: int
    flow_id: str
    direction: str
    tuple_value: Tuple5
    gateway_id: str
    kind: str = "heartbeat"
    seq: int = 0
    note: str = ""


@dataclass
class FaultEvent:
    time_ms: int
    kind: str
    flow_id: Optional[str] = None
    gateway_id: Optional[str] = None
    endpoint: Optional[EndpointKey] = None
    tuple_value: Optional[Tuple5] = None
    new_client_tuple: Optional[Tuple5] = None
    reason: str = ""
    seq: int = 0


@dataclass
class NewConnectionPlan:
    time_ms: int
    connection_id: str
    packet: object
    gateway_id: str


@dataclass
class FlowSpec:
    flow_id: str
    index: int
    client_tuple: Tuple5
    external_tuple: Tuple5
    return_tuple: Tuple5
    endpoint: EndpointKey
    pool_ip: str
    stale_candidate: bool = False
    close_at_ms: Optional[int] = None
    reuse_at_ms: Optional[int] = None
    reuse_preferred: bool = False


@dataclass
class TimelineItem:
    time_ms: int
    order: int
    kind: str
    packet: Optional[PlannedPacket] = None
    fault: Optional[FaultEvent] = None
    connection: Optional[NewConnectionPlan] = None


@dataclass
class CampaignPlan:
    seed: int
    duration_ms: int
    tick_ms: int
    flows: List[FlowSpec]
    packets: List[PlannedPacket]
    faults: List[FaultEvent]
    new_connections: List[NewConnectionPlan]
    timeline: List[TimelineItem] = field(default_factory=list)

    def flow(self, flow_id: str) -> FlowSpec:
        for flow in self.flows:
            if flow.flow_id == flow_id:
                return flow
        raise KeyError(flow_id)


def _client_tuple(index: int, server_ip: str) -> Tuple5:
    return Tuple5(
        "tcp",
        f"10.20.{index // 250}.{index % 250 + 1}",
        40000 + index,
        server_ip,
        443,
    )


def generate_plan(
    seed: int = 20261209,
    long_session_count: int = 240,
    new_connection_count: int = 300,
    duration_ms: int = 30_000,
    tick_ms: int = 100,
    stale_count: int = 20,
) -> CampaignPlan:
    rng = random.Random(seed)
    flows: List[FlowSpec] = []
    packets: List[PlannedPacket] = []
    faults: List[FaultEvent] = []
    new_connections: List[NewConnectionPlan] = []

    stale_indices = set(range(min(stale_count, long_session_count)))
    if long_session_count > 42:
        stale_indices.add(42)
    stale_indices = sorted(i for i in stale_indices if i < long_session_count)

    close_new_index = 2 if long_session_count > 2 else 0
    close_old_index = 0

    for index in range(long_session_count):
        flow_id = f"long-{index:05d}"
        pool_ip = ALL_POOL_IPS[index % len(ALL_POOL_IPS)]
        external_port = 31000 + index
        server_ip = f"198.51.100.{10 + (index % 6)}"
        client_tuple = _client_tuple(index, server_ip)
        external_tuple = Tuple5(
            "tcp", pool_ip, external_port, server_ip, 443
        )
        return_tuple = external_tuple.reverse()
        endpoint = EndpointKey("tcp", pool_ip, external_port)
        close_at = None
        reuse_at = None
        reuse_preferred = False
        if index == close_new_index:
            close_at = 12_000
            reuse_at = 20_000
            reuse_preferred = True
        if index == close_old_index:
            close_at = 24_000
            reuse_at = 29_000
            reuse_preferred = True
        flows.append(
            FlowSpec(
                flow_id=flow_id,
                index=index,
                client_tuple=client_tuple,
                external_tuple=external_tuple,
                return_tuple=return_tuple,
                endpoint=endpoint,
                pool_ip=pool_ip,
                stale_candidate=index in stale_indices,
                close_at_ms=close_at,
                reuse_at_ms=reuse_at,
                reuse_preferred=reuse_preferred,
            )
        )

        for second in range(0, duration_ms + 1, 1000):
            if close_at is not None and second > close_at:
                break
            outbound_time = second
            outbound_gateway = "gw-a" if second < 1000 else "gw-b"
            packets.append(
                PlannedPacket(
                    time_ms=outbound_time,
                    flow_id=flow_id,
                    direction="out",
                    tuple_value=client_tuple,
                    gateway_id=outbound_gateway,
                    kind="heartbeat_out",
                    seq=1000 + second // 1000,
                )
            )
            return_time = second + 120
            if return_time <= duration_ms:
                if second < 1000:
                    return_gateway = "gw-a"
                else:
                    return_gateway = (
                        "gw-a" if rng.random() < 0.28 else "gw-b"
                    )
                packets.append(
                    PlannedPacket(
                        time_ms=return_time,
                        flow_id=flow_id,
                        direction="return",
                        tuple_value=return_tuple,
                        gateway_id=return_gateway,
                        kind="heartbeat_return",
                        seq=2000 + second // 1000,
                    )
                )

    faults.append(
        FaultEvent(
            time_ms=1_000,
            kind="rollout_start",
            gateway_id="gw-a",
            reason="rolling-upgrade-primary-drain",
        )
    )
    faults.append(
        FaultEvent(
            time_ms=2_000,
            kind="pool_shrink",
            reason="remove-old-pool-ips-from-allocation",
        )
    )
    faults.append(
        FaultEvent(
            time_ms=3_000,
            kind="ha_fence",
            gateway_id="gw-a",
            reason="primary-standby-switch-fence-old-owner",
        )
    )
    faults.append(
        FaultEvent(
            time_ms=11_000,
            kind="restart_gateway",
            gateway_id="gw-a",
            reason="rolling-upgrade-restart-fixed-version",
        )
    )

    for offset, index in enumerate(stale_indices):
        flow = flows[index]
        stale_time = 4_000 + offset * 5
        faults.append(
            FaultEvent(
                time_ms=stale_time,
                kind="stale_liveness",
                flow_id=flow.flow_id,
                gateway_id="gw-a",
                reason="legacy-aggressive-local-idle-timeout",
                tuple_value=flow.return_tuple,
            )
        )
        faults.append(
            FaultEvent(
                time_ms=4_500 + offset * 5,
                kind="alive_liveness",
                flow_id=flow.flow_id,
                gateway_id="gw-b",
                reason="conservative-keepalive-and-return-activity",
                tuple_value=flow.return_tuple,
            )
        )
        reuse_time = 6_000 + offset * 5
        new_client = Tuple5(
            "tcp",
            f"10.99.{offset // 250}.{offset % 250 + 1}",
            50_000 + offset,
            flow.client_tuple.dst_ip,
            flow.client_tuple.dst_port,
        )
        faults.append(
            FaultEvent(
                time_ms=reuse_time,
                kind="reuse_attempt",
                flow_id=flow.flow_id,
                gateway_id="gw-a",
                endpoint=flow.endpoint,
                new_client_tuple=new_client,
                reason="new-connection-same-external-five-tuple",
            )
        )
        faults.append(
            FaultEvent(
                time_ms=7_000 + offset * 5,
                kind="late_return",
                flow_id=flow.flow_id,
                gateway_id="gw-a",
                endpoint=flow.endpoint,
                tuple_value=flow.return_tuple,
                seq=800_000 + offset,
                reason="asymmetric-return-after-premature-release",
            )
        )

    for flow in flows:
        if flow.close_at_ms is not None:
            faults.append(
                FaultEvent(
                    time_ms=flow.close_at_ms,
                    kind="close_flow",
                    flow_id=flow.flow_id,
                    gateway_id="gw-b",
                    reason="graceful-fin",
                )
            )
        if flow.reuse_at_ms is not None and flow.reuse_preferred:
            new_client = Tuple5(
                "tcp",
                "10.98.0.7",
                52_000 + flow.index,
                flow.client_tuple.dst_ip,
                flow.client_tuple.dst_port,
            )
            reuse_kind = (
                "reuse_closed"
                if flow.pool_ip in NEW_POOL_IPS
                else "reuse_old_pool"
            )
            faults.append(
                FaultEvent(
                    time_ms=flow.reuse_at_ms,
                    kind=reuse_kind,
                    flow_id=flow.flow_id,
                    gateway_id="gw-b",
                    endpoint=flow.endpoint,
                    new_client_tuple=new_client,
                    reason="recycle-after-guaranteed-quarantine",
                )
            )

    for index in range(new_connection_count):
        time_ms = min(duration_ms - 1_000, index * max(1, (20_000 // max(1, new_connection_count))))
        client_tuple = Tuple5(
            "tcp",
            f"10.30.{index // 250}.{index % 250 + 1}",
            41_000 + index,
            "198.51.100.20",
            80,
        )
        ingress_gateway = "gw-a" if time_ms < 2_000 else "gw-b"
        packet = Packet(
            packet_id=f"new-syn-{index:05d}",
            direction="out",
            tuple=client_tuple,
            now=time_ms,
            flags="SYN",
            ingress_gateway=ingress_gateway,
            note="normal-new-connection",
        )
        new_connections.append(
            NewConnectionPlan(
                time_ms=time_ms,
                connection_id=f"new-{index:05d}",
                packet=packet,
                gateway_id=ingress_gateway,
            )
        )

    timeline: List[TimelineItem] = []
    for packet in packets:
        timeline.append(
            TimelineItem(packet.time_ms, 0, "packet", packet=packet)
        )
    for fault in faults:
        timeline.append(
            TimelineItem(fault.time_ms, 1, "fault", fault=fault)
        )
    for connection in new_connections:
        timeline.append(
            TimelineItem(connection.time_ms, 2, "connection", connection=connection)
        )
    timeline.sort(key=lambda item: (item.time_ms, item.order))
    return CampaignPlan(
        seed=seed,
        duration_ms=duration_ms,
        tick_ms=tick_ms,
        flows=flows,
        packets=packets,
        faults=faults,
        new_connections=new_connections,
        timeline=timeline,
    )

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, Optional


class Protocol(str, Enum):
    TCP = "tcp"
    UDP = "udp"


class SessionState(str, Enum):
    NEW = "new"
    ESTABLISHED = "established"
    MIGRATING = "migrating"
    CLOSING = "closing"
    CLOSED = "closed"
    RECOVERED = "recovered"


class BindingState(str, Enum):
    ACTIVE = "active"
    MIGRATING = "migrating"
    RELEASE_PENDING = "release_pending"
    QUARANTINED = "quarantined"
    RECLAIMED = "reclaimed"


class PoolAddressState(str, Enum):
    ACTIVE = "active"
    DRAINING = "draining"
    RETIRED = "retired"


class EventType(str, Enum):
    POOL_GENERATION = "pool_generation"
    SNAPSHOT = "snapshot"
    SESSION_UPSERT = "session_upsert"
    SESSION_MIGRATE = "session_migrate"
    SESSION_CLOSE = "session_close"
    BINDING_RELEASE = "binding_release"
    BINDING_RECLAIM = "binding_reclaim"
    LIVENESS = "liveness"
    ACK = "ack"


class Action(str, Enum):
    FORWARD_OUTBOUND = "forward_outbound"
    DELIVER_RETURN = "deliver_return"
    FORWARD_STALE_REPLICA = "forward_stale_replica"
    REDIRECT_OWNER = "redirect_owner"
    DROP = "drop"
    RESET = "reset"
    ALLOCATED = "allocated"
    BLOCKED = "blocked"


class DropReason:
    CONNTRACK_MISSING = "conntrack_missing"
    NO_BINDING = "no_binding"
    STALE_LOCAL_ENTRY = "stale_local_entry"
    GENERATION_MISMATCH = "generation_mismatch"
    UNMATCHED_RETURN_FLOW = "unmatched_return_flow"
    QUARANTINED_ENDPOINT = "quarantined_endpoint"
    OLD_POOL_ADDRESS = "old_pool_address_not_allocatable"
    POOL_EXHAUSTED = "pool_exhausted"
    BUDGET_EXCEEDED = "table_budget_exceeded"
    SYNC_BACKLOG_LIMIT = "sync_backlog_limit"
    SESSION_CLOSED = "session_closed"
    FENCED_GATEWAY = "fenced_gateway"
    INVALID_TUPLE = "invalid_tuple"


class NatValidatorError(RuntimeError):
    """Base class for deterministic validator failures."""


class BudgetExceeded(NatValidatorError):
    pass


class SyncBacklogLimit(NatValidatorError):
    pass


class EndpointUnavailable(NatValidatorError):
    pass


@dataclass(frozen=True, order=True)
class Tuple5:
    protocol: str
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int

    def __post_init__(self) -> None:
        protocol = self.protocol.lower()
        if protocol not in {item.value for item in Protocol}:
            raise ValueError(f"unsupported protocol: {self.protocol!r}")
        for port in (self.src_port, self.dst_port):
            if not isinstance(port, int) or isinstance(port, bool):
                raise ValueError("ports must be integers")
            if not 1 <= port <= 65535:
                raise ValueError(f"port out of range: {port}")
        if not self.src_ip or not self.dst_ip:
            raise ValueError("IP addresses are required")
        object.__setattr__(self, "protocol", protocol)

    def key(self) -> str:
        return (
            f"{self.protocol}:{self.src_ip}:{self.src_port}"
            f"->{self.dst_ip}:{self.dst_port}"
        )

    def reverse(self) -> "Tuple5":
        return Tuple5(
            self.protocol,
            self.dst_ip,
            self.dst_port,
            self.src_ip,
            self.src_port,
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "protocol": self.protocol,
            "src_ip": self.src_ip,
            "src_port": self.src_port,
            "dst_ip": self.dst_ip,
            "dst_port": self.dst_port,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Tuple5":
        return cls(
            protocol=str(data["protocol"]),
            src_ip=str(data["src_ip"]),
            src_port=int(data["src_port"]),
            dst_ip=str(data["dst_ip"]),
            dst_port=int(data["dst_port"]),
        )


@dataclass(frozen=True)
class EndpointKey:
    protocol: str
    ip: str
    port: int

    def __post_init__(self) -> None:
        protocol = self.protocol.lower()
        if protocol not in {item.value for item in Protocol}:
            raise ValueError(f"unsupported protocol: {self.protocol!r}")
        if not 1 <= self.port <= 65535:
            raise ValueError(f"port out of range: {self.port}")
        object.__setattr__(self, "protocol", protocol)

    @classmethod
    def from_source(cls, tuple_value: Tuple5) -> "EndpointKey":
        return cls(tuple_value.protocol, tuple_value.src_ip, tuple_value.src_port)

    @classmethod
    def from_return_destination(cls, tuple_value: Tuple5) -> "EndpointKey":
        return cls(tuple_value.protocol, tuple_value.dst_ip, tuple_value.dst_port)

    def key(self) -> str:
        return f"{self.protocol}/{self.ip}:{self.port}"

    def to_dict(self) -> Dict[str, Any]:
        return {"protocol": self.protocol, "ip": self.ip, "port": self.port}


@dataclass
class Packet:
    packet_id: str
    direction: str  # "out" is client -> server; "return" is server -> NAT
    tuple: Tuple5
    now: int
    flags: str = ""
    payload_bytes: int = 0
    seq: int = 0
    ingress_gateway: Optional[str] = None
    note: str = ""

    def __post_init__(self) -> None:
        if self.direction not in {"out", "return"}:
            raise ValueError(f"invalid packet direction: {self.direction}")
        if self.now < 0:
            raise ValueError("timestamp must be non-negative")


@dataclass
class Decision:
    action: str
    reason: str = ""
    ok: bool = False
    matched_session_id: Optional[str] = None
    binding_id: Optional[str] = None
    endpoint: Optional[EndpointKey] = None
    translated: Optional[Tuple5] = None
    target_gateway: Optional[str] = None
    generation: Optional[int] = None
    reset_sent: bool = False
    detail: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "action": self.action,
            "reason": self.reason,
            "ok": self.ok,
            "matched_session_id": self.matched_session_id,
            "binding_id": self.binding_id,
            "endpoint": self.endpoint.to_dict() if self.endpoint else None,
            "translated": self.translated.to_dict() if self.translated else None,
            "target_gateway": self.target_gateway,
            "generation": self.generation,
            "reset_sent": self.reset_sent,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class NatConfig:
    convergence_deadline_ms: int = 30_000
    long_idle_timeout_ms: int = 300_000
    legacy_idle_timeout_ms: int = 2_500
    return_grace_ms: int = 10_000
    reclaim_guard_ms: int = 8_000
    tombstone_ttl_ms: int = 30_000
    sync_delay_min_ms: int = 10
    sync_delay_max_ms: int = 300
    special_sync_delay_ms: int = 4_000
    sync_pump_batch: int = 1024
    max_sync_backlog: int = 4_096
    max_pending_reclaims: int = 2_048
    max_sessions: int = 12_000
    max_bindings: int = 12_000
    max_table_entries: int = 20_000
    max_table_bytes: int = 16 * 1024 * 1024
    session_bytes: int = 420
    binding_bytes: int = 220
    reclaim_bytes: int = 180
    sync_event_bytes: int = 260
    setup_base_us: int = 1_000
    retention_min: float = 0.995
    p99_overhead_max: float = 0.10

    def validate(self) -> None:
        if self.convergence_deadline_ms <= 0:
            raise ValueError("convergence deadline must be positive")
        if self.reclaim_guard_ms <= 0 or self.tombstone_ttl_ms <= 0:
            raise ValueError("reclaim timing must be positive")
        if self.max_sync_backlog <= 0 or self.max_pending_reclaims <= 0:
            raise ValueError("bounded queues must have positive limits")
        if self.max_table_bytes <= 0 or self.max_table_entries <= 0:
            raise ValueError("table budgets must be positive")
        if not 0.0 <= self.retention_min <= 1.0:
            raise ValueError("retention threshold must be in [0, 1]")
        if self.p99_overhead_max < 0:
            raise ValueError("P99 overhead limit must be non-negative")

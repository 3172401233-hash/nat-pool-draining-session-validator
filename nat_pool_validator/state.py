from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, Optional

from .bounded import MemoryBudget
from .model import (
    BindingState,
    EndpointKey,
    NatConfig,
    SessionState,
    Tuple5,
)


@dataclass
class SessionRecord:
    session_id: str
    client_tuple: Tuple5
    external_tuple: Tuple5
    return_tuple: Tuple5
    endpoint: EndpointKey
    binding_id: str
    owner_gateway: str
    pool_ip: str
    pool_generation: int
    state: str = SessionState.NEW.value
    created_at: int = 0
    updated_at: int = 0
    last_outbound_at: Optional[int] = None
    last_return_at: Optional[int] = None
    last_activity_at: int = 0
    alive: bool = True
    terminal: bool = False
    close_reason: Optional[str] = None
    migration_epoch: int = 0
    sync_revision: int = 0
    packet_count: int = 0
    return_count: int = 0
    misroute_count: int = 0
    note: str = ""

    def touch(self, now: int, direction: str) -> None:
        self.updated_at = now
        self.last_activity_at = now
        self.packet_count += 1
        if direction == "out":
            self.last_outbound_at = now
        else:
            self.last_return_at = now
            self.return_count += 1

    def to_event_dict(self) -> dict:
        return {
            "session_id": self.session_id,
            "client_tuple": self.client_tuple.to_dict(),
            "external_tuple": self.external_tuple.to_dict(),
            "return_tuple": self.return_tuple.to_dict(),
            "endpoint": self.endpoint.to_dict(),
            "binding_id": self.binding_id,
            "owner_gateway": self.owner_gateway,
            "pool_ip": self.pool_ip,
            "pool_generation": self.pool_generation,
            "state": self.state,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "last_outbound_at": self.last_outbound_at,
            "last_return_at": self.last_return_at,
            "last_activity_at": self.last_activity_at,
            "alive": self.alive,
            "terminal": self.terminal,
            "close_reason": self.close_reason,
            "migration_epoch": self.migration_epoch,
            "sync_revision": self.sync_revision,
            "packet_count": self.packet_count,
            "return_count": self.return_count,
            "misroute_count": self.misroute_count,
            "note": self.note,
        }


@dataclass
class Binding:
    key: EndpointKey
    binding_id: str
    session_id: str
    owner_gateway: str
    pool_generation: int
    generation: int
    fence_token: str
    owner_epoch: int = 0
    state: str = BindingState.ACTIVE.value
    created_at: int = 0
    updated_at: int = 0
    expected_forward: Optional[Tuple5] = None
    expected_return: Optional[Tuple5] = None

    def to_event_dict(self) -> dict:
        return {
            "key": self.key.to_dict(),
            "binding_id": self.binding_id,
            "session_id": self.session_id,
            "owner_gateway": self.owner_gateway,
            "pool_generation": self.pool_generation,
            "generation": self.generation,
            "fence_token": self.fence_token,
            "owner_epoch": self.owner_epoch,
            "state": self.state,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "expected_forward": self.expected_forward.to_dict()
            if self.expected_forward
            else None,
            "expected_return": self.expected_return.to_dict()
            if self.expected_return
            else None,
        }


@dataclass
class ReclaimRecord:
    key: EndpointKey
    binding_id: str
    session_id: str
    generation: int
    released_at: int
    guard_until: int
    tombstone_until: int
    reason: str
    state: str = "quarantine"
    acknowledgements: Dict[str, bool] = field(default_factory=dict)

    def to_event_dict(self) -> dict:
        return {
            "key": self.key.to_dict(),
            "binding_id": self.binding_id,
            "session_id": self.session_id,
            "generation": self.generation,
            "released_at": self.released_at,
            "guard_until": self.guard_until,
            "tombstone_until": self.tombstone_until,
            "reason": self.reason,
            "state": self.state,
            "acknowledgements": dict(self.acknowledgements),
        }


class StateStore:
    """Authoritative in-memory forwarding context and bounded indexes."""

    def __init__(self, config: NatConfig) -> None:
        self.config = config
        self.budget = MemoryBudget(
            config.max_table_entries, config.max_table_bytes
        )
        self.sessions: Dict[str, SessionRecord] = {}
        self.bindings: Dict[EndpointKey, Binding] = {}
        self.reclaims: Dict[EndpointKey, ReclaimRecord] = {}
        self.sessions_by_client: Dict[Tuple5, str] = {}
        self.sessions_by_return: Dict[Tuple5, str] = {}
        self.endpoint_generations: Dict[EndpointKey, int] = {}

    def add_session(self, session: SessionRecord) -> None:
        if session.session_id in self.sessions:
            return
        if len(self.sessions) >= self.config.max_sessions:
            from .model import BudgetExceeded

            raise BudgetExceeded(
                f"session limit {self.config.max_sessions} reached"
            )
        self.budget.reserve(self.config.session_bytes)
        self.sessions[session.session_id] = session
        self.sessions_by_client[session.client_tuple] = session.session_id
        self.sessions_by_return[session.return_tuple] = session.session_id

    def remove_session(self, session_id: str) -> None:
        session = self.sessions.pop(session_id, None)
        if session is None:
            return
        self.sessions_by_client.pop(session.client_tuple, None)
        self.sessions_by_return.pop(session.return_tuple, None)
        self.budget.release(self.config.session_bytes)

    def get_session(self, session_id: str) -> Optional[SessionRecord]:
        return self.sessions.get(session_id)

    def session_by_client_tuple(self, tuple_value: Tuple5) -> Optional[SessionRecord]:
        session_id = self.sessions_by_client.get(tuple_value)
        return self.sessions.get(session_id) if session_id else None

    def session_by_return_tuple(self, tuple_value: Tuple5) -> Optional[SessionRecord]:
        session_id = self.sessions_by_return.get(tuple_value)
        return self.sessions.get(session_id) if session_id else None

    def add_binding(self, binding: Binding) -> None:
        if binding.key in self.bindings:
            raise ValueError(f"binding already exists for {binding.key.key()}")
        if len(self.bindings) >= self.config.max_bindings:
            from .model import BudgetExceeded

            raise BudgetExceeded(f"binding limit {self.config.max_bindings} reached")
        self.budget.reserve(self.config.binding_bytes)
        self.bindings[binding.key] = binding
        self.endpoint_generations[binding.key] = binding.generation

    def update_binding(self, binding: Binding) -> None:
        self.bindings[binding.key] = binding
        self.endpoint_generations[binding.key] = binding.generation

    def remove_binding(self, key: EndpointKey) -> Optional[Binding]:
        binding = self.bindings.pop(key, None)
        if binding is not None:
            self.budget.release(self.config.binding_bytes)
        return binding

    def add_reclaim(self, reclaim: ReclaimRecord) -> None:
        if len(self.reclaims) >= self.config.max_pending_reclaims:
            from .model import BudgetExceeded

            raise BudgetExceeded(
                "pending reclaim limit "
                f"{self.config.max_pending_reclaims} reached"
            )
        if reclaim.key in self.reclaims:
            raise ValueError(f"reclaim already exists for {reclaim.key.key()}")
        self.budget.reserve(self.config.reclaim_bytes)
        self.reclaims[reclaim.key] = reclaim

    def remove_reclaim(self, key: EndpointKey) -> Optional[ReclaimRecord]:
        reclaim = self.reclaims.pop(key, None)
        if reclaim is not None:
            self.budget.release(self.config.reclaim_bytes)
        return reclaim

    def endpoint_reserved(self, key: EndpointKey) -> bool:
        return key in self.bindings or key in self.reclaims

    def next_generation(self, key: EndpointKey) -> int:
        return self.endpoint_generations.get(key, 0) + 1

    def stats(self) -> Dict[str, int]:
        return {
            "sessions": len(self.sessions),
            "bindings": len(self.bindings),
            "pending_reclaims": len(self.reclaims),
            "table_entries": self.budget.entries,
            "table_bytes": self.budget.bytes_used,
            "high_table_entries": self.budget.high_entries,
            "high_table_bytes": self.budget.high_bytes,
        }

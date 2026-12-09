from __future__ import annotations

import heapq
import itertools
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from .bounded import Metrics
from .model import EventType, NatConfig, SyncBacklogLimit


@dataclass
class SyncEvent:
    seq: int
    event_type: str
    created_at: int
    payload: Any
    revision: int = 0


@dataclass
class Delivery:
    gateway_id: str
    event: SyncEvent
    deliver_at: int


class SyncFabric:
    """Per-gateway delayed event heaps with a global backlog hard cap."""

    def __init__(self, config: NatConfig, metrics: Optional[Metrics] = None) -> None:
        self.config = config
        self.metrics = metrics or Metrics()
        self.queues: Dict[str, List[Tuple[int, int, SyncEvent]]] = {}
        self._event_seq = itertools.count(1)
        self._delivery_seq = itertools.count(1)
        self.published_events = 0
        self.delivered_events = 0

    def add_gateway(self, gateway_id: str) -> None:
        self.queues.setdefault(gateway_id, [])

    def backlog_size(self) -> int:
        return sum(len(queue) for queue in self.queues.values())

    def gateway_backlog(self, gateway_id: str) -> int:
        return len(self.queues.get(gateway_id, []))

    def publish(
        self,
        event_type: EventType | str,
        payload: Any,
        now: int,
        targets: List[str],
        delay_ms: Optional[int] = None,
        revision: int = 0,
    ) -> SyncEvent:
        if not targets:
            raise ValueError("sync event requires at least one target")
        event_type_value = (
            event_type.value if isinstance(event_type, EventType) else str(event_type)
        )
        if self.backlog_size() + len(targets) > self.config.max_sync_backlog:
            self.metrics.inc("sync_backlog_rejections")
            raise SyncBacklogLimit(
                "sync backlog cap "
                f"{self.config.max_sync_backlog} would be exceeded: "
                f"current={self.backlog_size()}, targets={len(targets)}"
            )
        event = SyncEvent(
            seq=next(self._event_seq),
            event_type=event_type_value,
            created_at=now,
            payload=payload,
            revision=revision,
        )
        self.published_events += 1
        self.metrics.inc("sync_events_published")
        for gateway_id in targets:
            if gateway_id not in self.queues:
                self.add_gateway(gateway_id)
            if delay_ms is None:
                delay = 0
            else:
                delay = max(0, int(delay_ms))
            deliver_at = now + delay
            heapq.heappush(
                self.queues[gateway_id],
                (deliver_at, next(self._delivery_seq), event),
            )
        self.metrics.observe_high("sync_backlog", self.backlog_size())
        return event

    def drain_due(self, now: int, batch: Optional[int] = None) -> List[Delivery]:
        limit = batch if batch is not None else self.config.sync_pump_batch
        deliveries: List[Delivery] = []
        for gateway_id, queue in self.queues.items():
            while queue and queue[0][0] <= now and len(deliveries) < limit:
                deliver_at, _, event = heapq.heappop(queue)
                deliveries.append(Delivery(gateway_id, event, deliver_at))
                self.delivered_events += 1
                self.metrics.inc("sync_events_delivered")
        self.metrics.observe_high("sync_backlog", self.backlog_size())
        return deliveries

    def drain_all(self, now: int) -> List[Delivery]:
        return self.drain_due(now, batch=10**12)


class GatewayReplica:
    """Local conntrack replica on one gateway incarnation."""

    def __init__(self, gateway_id: str, version: str = "validator-v2") -> None:
        self.gateway_id = gateway_id
        self.version = version
        self.alive = True
        self.fenced = False
        self.incarnation = 1
        self.pool_generation = 1
        self.applied_revision = 0
        self.sessions: Dict[str, Any] = {}
        self.bindings: Dict[Any, Any] = {}
        self.by_client: Dict[Any, str] = {}
        self.by_return: Dict[Any, str] = {}

    def reset(self, version: Optional[str] = None) -> None:
        self.sessions.clear()
        self.bindings.clear()
        self.by_client.clear()
        self.by_return.clear()
        self.applied_revision = 0
        self.fenced = False
        self.incarnation += 1
        if version:
            self.version = version

    def upsert_session(self, session: Any, binding: Any = None) -> None:
        self.sessions[session.session_id] = session
        self.by_client[session.client_tuple] = session.session_id
        self.by_return[session.return_tuple] = session.session_id
        if binding is not None:
            self.bindings[binding.key] = binding

    def apply_event(self, event: SyncEvent) -> None:
        payload = event.payload or {}
        if event.event_type in {
            EventType.SESSION_UPSERT.value,
            EventType.SESSION_MIGRATE.value,
        }:
            session = payload["session"]
            binding = payload.get("binding")
            self.upsert_session(session, binding)
            if event.event_type == EventType.SESSION_MIGRATE.value and binding is not None:
                binding.state = "active"
        elif event.event_type == EventType.SESSION_CLOSE.value:
            session = self.sessions.get(payload["session_id"])
            if session is not None:
                session.state = "closing"
                session.terminal = True
                session.close_reason = payload.get("reason", "close")
        elif event.event_type == EventType.BINDING_RELEASE.value:
            key = payload["key"]
            binding = self.bindings.get(key)
            if binding is not None:
                binding.state = payload.get("state", "release_pending")
        elif event.event_type == EventType.BINDING_RECLAIM.value:
            key = payload["key"]
            self.bindings.pop(key, None)
        elif event.event_type == EventType.POOL_GENERATION.value:
            self.pool_generation = int(payload.get("generation", self.pool_generation))
        elif event.event_type == EventType.SNAPSHOT.value:
            for session in payload.get("sessions", []):
                binding = None
                for candidate in payload.get("bindings", []):
                    if candidate.session_id == session.session_id:
                        binding = candidate
                        break
                self.upsert_session(session, binding)
        self.applied_revision = max(self.applied_revision, event.seq)

from __future__ import annotations

import copy
import itertools
import random
import secrets
from typing import Dict, List, Optional, Tuple

from .bounded import Metrics
from .liveness import LivenessArbiter, LivenessObservation
from .model import (
    Action,
    BindingState,
    Decision,
    EndpointKey,
    EventType,
    NatConfig,
    Packet,
    SessionState,
    Tuple5,
)
from .pool import PoolManager
from .router import route_packet
from .state import Binding, ReclaimRecord, SessionRecord, StateStore
from .sync import GatewayReplica, SyncFabric


DEFAULT_POOLS: Dict[str, Tuple[int, int]] = {
    "203.0.113.10": (30000, 39999),
    "203.0.113.11": (30000, 39999),
    "203.0.113.12": (30000, 39999),
    "203.0.113.13": (30000, 39999),
}


class SafeNatCluster:
    """Authoritative safe NAT plane plus delayed gateway replicas."""

    def __init__(
        self,
        config: Optional[NatConfig] = None,
        gateway_ids: Tuple[str, ...] = ("gw-a", "gw-b"),
        pools: Optional[Dict[str, Tuple[int, int]]] = None,
        rng: Optional[random.Random] = None,
        metrics: Optional[Metrics] = None,
        gateway_versions: Optional[Dict[str, str]] = None,
    ) -> None:
        self.config = config or NatConfig()
        self.config.validate()
        self.rng = rng or random.Random(20261209)
        self.metrics = metrics or Metrics()
        self.store = StateStore(self.config)
        self.pools = PoolManager(
            self.config, pools if pools is not None else dict(DEFAULT_POOLS), generation=1
        )
        self.sync = SyncFabric(self.config, self.metrics)
        self.gateways: Dict[str, GatewayReplica] = {}
        versions = gateway_versions or {
            "gw-a": "legacy-v1.8-aggressive-ttl",
            "gw-b": "fixed-v1.9-conservative",
        }
        for gateway_id in gateway_ids:
            self.sync.add_gateway(gateway_id)
            self.gateways[gateway_id] = GatewayReplica(
                gateway_id, versions.get(gateway_id, "fixed-v1.9")
            )
        self.arbiter = LivenessArbiter(self.config)
        self._id_counter = itertools.count(1)
        self.pending_migrations: Dict[str, Dict[str, bool]] = {}
        self.pool_acks: Dict[int, Dict[str, object]] = {}
        self.rotation_started_at: Optional[int] = None
        self.converged_at: Optional[int] = None
        self.rotation_converged_at: Optional[int] = None

    @property
    def gateway_ids(self) -> List[str]:
        return list(self.gateways.keys())

    def _next_id(self, prefix: str) -> str:
        return f"{prefix}-{next(self._id_counter):06d}"

    def _sync_delay(self, special: bool = False) -> int:
        if special:
            return self.config.special_sync_delay_ms
        return self.rng.randint(
            self.config.sync_delay_min_ms, self.config.sync_delay_max_ms
        )

    def _publish_session(
        self,
        session: SessionRecord,
        binding: Binding,
        now: int,
        delay_ms: Optional[int] = None,
    ):
        if delay_ms is None:
            delay_ms = self._sync_delay()
        event = self.sync.publish(
            EventType.SESSION_UPSERT,
            {
                "session": copy.copy(session),
                "binding": copy.copy(binding),
            },
            now,
            self.gateway_ids,
            delay_ms=delay_ms,
        )
        session.sync_revision = event.seq
        return event

    def register_session(
        self,
        *,
        session_id: str,
        client_tuple: Tuple5,
        external_tuple: Tuple5,
        owner_gateway: str,
        now: int,
        pool_generation: Optional[int] = None,
        binding_id: Optional[str] = None,
        publish: bool = True,
        delay_ms: Optional[int] = None,
    ) -> Tuple[SessionRecord, Binding]:
        endpoint = EndpointKey.from_source(external_tuple)
        if self.store.endpoint_reserved(endpoint):
            raise ValueError(f"endpoint {endpoint.key()} is already reserved")
        address = self.pools.get(endpoint.ip)
        effective_generation = (
            pool_generation if pool_generation is not None
            else address.generation if address is not None
            else self.pools.generation
        )
        generation = self.store.next_generation(endpoint)
        binding_id = binding_id or self._next_id("bind")
        fence_token = secrets.token_hex(12)
        return_tuple = external_tuple.reverse()
        session = SessionRecord(
            session_id=session_id,
            client_tuple=client_tuple,
            external_tuple=external_tuple,
            return_tuple=return_tuple,
            endpoint=endpoint,
            binding_id=binding_id,
            owner_gateway=owner_gateway,
            pool_ip=endpoint.ip,
            pool_generation=effective_generation,
            state=SessionState.ESTABLISHED.value,
            created_at=now,
            updated_at=now,
            last_outbound_at=now,
            last_return_at=now,
            last_activity_at=now,
        )
        binding = Binding(
            key=endpoint,
            binding_id=binding_id,
            session_id=session_id,
            owner_gateway=owner_gateway,
            pool_generation=effective_generation,
            generation=generation,
            fence_token=fence_token,
            owner_epoch=0,
            state=BindingState.ACTIVE.value,
            created_at=now,
            updated_at=now,
            expected_forward=external_tuple,
            expected_return=return_tuple,
        )
        self.store.add_session(session)
        self.store.add_binding(binding)
        self.metrics.inc("sessions_registered")
        if publish:
            self._publish_session(session, binding, now, delay_ms)
        return session, binding

    def open_connection(
        self,
        packet: Packet,
        gateway_id: Optional[str] = None,
        now: Optional[int] = None,
        preferred: Optional[EndpointKey] = None,
    ) -> Decision:
        current_time = packet.now if now is None else now
        gateway = gateway_id or packet.ingress_gateway or self.gateway_ids[0]
        try:
            endpoint, address = self.pools.allocate(
                packet.tuple.protocol, self.store, current_time, preferred
            )
        except Exception as exc:
            self.metrics.inc("endpoint_allocations_blocked")
            return Decision(
                action=Action.BLOCKED.value,
                reason=str(exc),
                ok=False,
                endpoint=preferred,
            )

        external_tuple = Tuple5(
            packet.tuple.protocol,
            endpoint.ip,
            endpoint.port,
            packet.tuple.dst_ip,
            packet.tuple.dst_port,
        )
        session, binding = self.register_session(
            session_id=self._next_id("sess"),
            client_tuple=packet.tuple,
            external_tuple=external_tuple,
            owner_gateway=gateway,
            now=current_time,
            pool_generation=address.generation,
        )
        self.metrics.inc("new_connections_allocated")
        return Decision(
            action=Action.ALLOCATED.value,
            reason="unique_endpoint_binding_created",
            ok=True,
            matched_session_id=session.session_id,
            binding_id=binding.binding_id,
            endpoint=endpoint,
            translated=external_tuple,
            generation=binding.generation,
            detail={"owner_gateway": gateway},
        )

    def attempt_endpoint_reuse(
        self,
        endpoint: EndpointKey,
        packet: Packet,
        gateway_id: str,
        now: int,
    ) -> Decision:
        return self.open_connection(
            packet, gateway_id=gateway_id, now=now, preferred=endpoint
        )

    def handle_packet(
        self, packet: Packet, gateway_id: Optional[str] = None
    ) -> Decision:
        self.metrics.inc("packets_processed")
        decision = route_packet(self, packet, gateway_id or packet.ingress_gateway or self.gateway_ids[0])
        self.metrics.inc(f"decision_{decision.action}")
        return decision

    def report_liveness(
        self,
        gateway_id: str,
        session_id: str,
        now: int,
        alive: bool,
        reason: str,
        idle_ms: Optional[int] = None,
    ):
        session = self.store.get_session(session_id)
        if session is None:
            raise KeyError(f"unknown session {session_id}")
        observation = LivenessObservation(
            gateway_id=gateway_id,
            session_id=session_id,
            now=now,
            alive=alive,
            reason=reason,
            idle_ms=idle_ms,
        )
        self.arbiter.submit(observation)
        return self.arbiter.arbitrate(session, now)

    def request_release(
        self, session_id: str, gateway_id: str, now: int, reason: str
    ) -> Decision:
        session = self.store.get_session(session_id)
        if session is None:
            return Decision(
                action=Action.BLOCKED.value,
                reason=f"unknown_session:{session_id}",
                ok=False,
            )
        arbitration = self.arbiter.arbitrate(session, now)
        if not arbitration.alive:
            reclaim = self.begin_release(session_id, now, reason)
            return Decision(
                action="release_started",
                reason="liveness_arbiter_authorized_release",
                ok=True,
                matched_session_id=session_id,
                endpoint=reclaim.key,
                generation=reclaim.generation,
                detail={"arbitration_reasons": arbitration.reasons},
            )
        self.metrics.inc("premature_release_blocked")
        return Decision(
            action=Action.BLOCKED.value,
            reason="liveness_arbitration_keeps_session:" + ";".join(arbitration.reasons),
            ok=False,
            matched_session_id=session_id,
            endpoint=session.endpoint,
            generation=self.store.bindings[session.endpoint].generation
            if session.endpoint in self.store.bindings
            else None,
            detail={
                "arbitration_alive": False,
                "reasons": arbitration.reasons,
                "conflicting_gateways": arbitration.conflicting_gateways,
            },
        )

    def begin_release(
        self, session_id: str, now: int, reason: str = "graceful_close"
    ) -> ReclaimRecord:
        session = self.store.get_session(session_id)
        if session is None:
            raise KeyError(f"unknown session {session_id}")
        existing = self.store.reclaims.get(session.endpoint)
        if existing is not None:
            return existing

        session.state = SessionState.CLOSING.value
        session.terminal = True
        session.close_reason = reason
        session.updated_at = now
        binding = self.store.bindings.get(session.endpoint)
        reclaim = ReclaimRecord(
            key=session.endpoint,
            binding_id=session.binding_id,
            session_id=session_id,
            generation=binding.generation
            if binding is not None
            else self.store.endpoint_generations.get(session.endpoint, 1),
            released_at=now,
            guard_until=now + self.config.reclaim_guard_ms,
            tombstone_until=now + self.config.tombstone_ttl_ms,
            reason=reason,
            acknowledgements={gateway_id: False for gateway_id in self.gateway_ids},
        )
        self.store.add_reclaim(reclaim)
        if binding is not None:
            binding.state = BindingState.RELEASE_PENDING.value
            binding.updated_at = now
            self.store.update_binding(binding)

        self.metrics.inc("releases_started")
        self.metrics.observe_high("pending_reclaims", len(self.store.reclaims))
        delay = self._sync_delay()
        self.sync.publish(
            EventType.SESSION_CLOSE,
            {"session_id": session_id, "reason": reason, "state": session.state},
            now,
            self.gateway_ids,
            delay_ms=delay,
        )
        self.sync.publish(
            EventType.BINDING_RELEASE,
            {
                "key": session.endpoint,
                "binding_id": session.binding_id,
                "state": BindingState.RELEASE_PENDING.value,
                "guard_until": reclaim.guard_until,
            },
            now,
            self.gateway_ids,
            delay_ms=delay,
        )
        return reclaim

    def close_session(self, session_id: str, now: int, reason: str = "fin") -> ReclaimRecord:
        return self.begin_release(session_id, now, reason)

    def tick(self, now: int) -> None:
        for key in list(self.store.reclaims.keys()):
            reclaim = self.store.reclaims.get(key)
            if reclaim is None:
                continue
            if now >= reclaim.guard_until and key in self.store.bindings:
                self.store.remove_binding(key)
                reclaim.state = "tombstone"
                self.metrics.inc("reclaim_guard_completed")
                self.sync.publish(
                    EventType.BINDING_RECLAIM,
                    {"key": key, "generation": reclaim.generation},
                    now,
                    self.gateway_ids,
                    delay_ms=0,
                )
            if now >= reclaim.tombstone_until:
                self.store.remove_reclaim(key)
                self.metrics.inc("reclaims_completed")
        retired = self.pools.retire_empty_addresses(self.store, now)
        if retired:
            self.metrics.inc("pool_addresses_retired", len(retired))
        self.metrics.observe_high("pending_reclaims", len(self.store.reclaims))
        self.metrics.observe_high("table_entries", self.store.budget.high_entries)
        self.metrics.observe_high("table_bytes", self.store.budget.high_bytes)

    def apply_pool_generation(
        self, active_ips: List[str], generation: int, now: int, delay_ms: Optional[int] = None
    ):
        self.pools.apply_generation(active_ips, generation, now)
        event = self.sync.publish(
            EventType.POOL_GENERATION,
            {
                "generation": generation,
                "active_ips": list(active_ips),
                "address_states": {
                    ip: address.state for ip, address in self.pools.addresses.items()
                },
            },
            now,
            self.gateway_ids,
            delay_ms=self._sync_delay() if delay_ms is None else delay_ms,
        )
        self.pool_acks[generation] = {
            "event_seq": event.seq,
            "acks": {gateway_id: False for gateway_id in self.gateway_ids},
        }
        self.metrics.inc("pool_generations_applied")
        return event

    def fence_gateway(self, gateway_id: str, fenced: bool = True) -> None:
        gateway = self.gateways[gateway_id]
        gateway.fenced = fenced
        if fenced:
            self.metrics.inc("gateways_fenced")

    def restart_gateway(self, gateway_id: str, version: str, now: int) -> None:
        gateway = self.gateways[gateway_id]
        gateway.reset(version=version)
        self.metrics.inc("gateway_restarts")
        self.publish_snapshot(gateway_id, now)

    def publish_snapshot(self, gateway_id: str, now: int, delay_ms: int = 50) -> None:
        payload = {
            "sessions": [copy.copy(session) for session in self.store.sessions.values()],
            "bindings": [copy.copy(binding) for binding in self.store.bindings.values()],
        }
        self.sync.publish(
            EventType.SNAPSHOT, payload, now, [gateway_id], delay_ms=delay_ms
        )

    def migrate_session(
        self,
        session_id: str,
        new_owner: str,
        now: int,
        delay_ms: Optional[int] = None,
    ):
        session = self.store.get_session(session_id)
        if session is None:
            raise KeyError(f"unknown session {session_id}")
        old_owner = session.owner_gateway
        if old_owner == new_owner:
            return None
        session.state = SessionState.MIGRATING.value
        session.migration_epoch += 1
        session.updated_at = now
        binding = self.store.bindings.get(session.endpoint)
        if binding is not None:
            binding.owner_gateway = new_owner
            binding.owner_epoch += 1
            binding.fence_token = secrets.token_hex(12)
            binding.state = BindingState.MIGRATING.value
            binding.updated_at = now
            self.store.update_binding(binding)
        session.owner_gateway = new_owner
        self.pending_migrations[session_id] = {
            gateway_id: False for gateway_id in self.gateway_ids
        }
        event = self.sync.publish(
            EventType.SESSION_MIGRATE,
            {
                "session": copy.copy(session),
                "binding": copy.copy(binding),
                "old_owner": old_owner,
                "new_owner": new_owner,
            },
            now,
            self.gateway_ids,
            delay_ms=self._sync_delay() if delay_ms is None else delay_ms,
        )
        self.metrics.inc("migrations_started")
        self.metrics.observe_high("pending_migrations", len(self.pending_migrations))
        return event

    def migrate_all(
        self,
        old_owner: str,
        new_owner: str,
        now: int,
        special_session_id: Optional[str] = None,
        special_delay_ms: Optional[int] = None,
    ) -> List[str]:
        session_ids = [
            session.session_id
            for session in self.store.sessions.values()
            if session.owner_gateway == old_owner and not session.terminal
        ]
        for session_id in session_ids:
            delay = (
                special_delay_ms
                if session_id == special_session_id and special_delay_ms is not None
                else None
            )
            self.migrate_session(session_id, new_owner, now, delay_ms=delay)
        return session_ids

    def pump_sync(self, now: int) -> List:
        deliveries = self.sync.drain_due(now)
        for delivery in deliveries:
            gateway = self.gateways[delivery.gateway_id]
            gateway.apply_event(delivery.event)
            self.metrics.inc("sync_events_applied")
            self._handle_ack(delivery.event, delivery.gateway_id)
        self.metrics.observe_high("sync_backlog", self.sync.backlog_size())
        return deliveries

    def _handle_ack(self, event, gateway_id: str) -> None:
        if event.event_type == EventType.SESSION_MIGRATE.value:
            session_id = event.payload["session"].session_id
            pending = self.pending_migrations.get(session_id)
            if pending is None:
                return
            pending[gateway_id] = True
            if all(pending.values()):
                session = self.store.get_session(session_id)
                if session is not None and session.state == SessionState.MIGRATING.value:
                    session.state = SessionState.ESTABLISHED.value
                    session.updated_at = event.created_at
                    binding = self.store.bindings.get(session.endpoint)
                    if binding is not None:
                        binding.state = BindingState.ACTIVE.value
                        self.store.update_binding(binding)
                self.pending_migrations.pop(session_id, None)
                self.metrics.inc("migrations_completed")
                self.metrics.observe_high("pending_migrations", len(self.pending_migrations))
        elif event.event_type == EventType.POOL_GENERATION.value:
            generation = int(event.payload["generation"])
            ack = self.pool_acks.get(generation)
            if ack is not None:
                acks = ack["acks"]
                if isinstance(acks, dict):
                    acks[gateway_id] = True

    def convergence(self, now: int) -> Dict[str, object]:
        pool_complete = all(
            all(bool(value) for value in ack["acks"].values())  # type: ignore[index]
            for ack in self.pool_acks.values()
        )
        return {
            "now_ms": now,
            "sync_backlog": self.sync.backlog_size(),
            "sync_backlog_limit": self.config.max_sync_backlog,
            "pending_migrations": len(self.pending_migrations),
            "pool_acks_complete": pool_complete,
            "gateway_applied_revisions": {
                gateway_id: gateway.applied_revision
                for gateway_id, gateway in self.gateways.items()
            },
            "store": self.store.stats(),
            "budget": self.store.budget.as_dict(),
        }

    def is_converged(self, now: int) -> bool:
        status = self.convergence(now)
        return (
            status["sync_backlog"] == 0
            and status["pending_migrations"] == 0
            and bool(status["pool_acks_complete"])
        )

    def mark_converged(self, now: int) -> Optional[int]:
        if self.converged_at is None and self.is_converged(now):
            self.converged_at = now
            self.metrics.inc("convergence_reached")
        return self.converged_at

    def is_rotation_converged(self) -> bool:
        if self.rotation_started_at is None or not self.pool_acks:
            return False
        pool_complete = all(
            all(bool(value) for value in ack["acks"].values())  # type: ignore[index]
            for ack in self.pool_acks.values()
        )
        return not self.pending_migrations and pool_complete

    def mark_rotation_converged(self, now: int) -> Optional[int]:
        if self.rotation_converged_at is None and self.is_rotation_converged():
            self.rotation_converged_at = now
            self.metrics.inc("rotation_convergence_reached")
        return self.rotation_converged_at

    def metrics_dict(self) -> Dict[str, int]:
        result = self.metrics.as_dict()
        result.update(self.store.stats())
        result["sync_backlog_current"] = self.sync.backlog_size()
        result["sync_events_published"] = self.sync.published_events
        result["sync_events_delivered"] = self.sync.delivered_events
        return result

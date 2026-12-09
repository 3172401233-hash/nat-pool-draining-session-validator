from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Deque, Dict, List, Optional

from .model import NatConfig
from .state import SessionRecord


@dataclass
class LivenessObservation:
    gateway_id: str
    session_id: str
    now: int
    alive: bool
    reason: str
    idle_ms: Optional[int] = None
    tcp_state: str = "established"


@dataclass
class LivenessDecision:
    alive: bool
    reasons: List[str] = field(default_factory=list)
    conflicting_gateways: List[str] = field(default_factory=list)
    observations: int = 0


class LivenessArbiter:
    """Arbitrates divergent gateway liveness views without a single TTL."""

    def __init__(self, config: NatConfig, history_per_session: int = 16) -> None:
        self.config = config
        self.history_per_session = history_per_session
        self.observations: Dict[str, Deque[LivenessObservation]] = defaultdict(
            lambda: deque(maxlen=history_per_session)
        )
        self.latest_by_gateway: Dict[tuple, LivenessObservation] = {}

    def submit(self, observation: LivenessObservation) -> None:
        self.observations[observation.session_id].append(observation)
        self.latest_by_gateway[(observation.session_id, observation.gateway_id)] = observation

    def arbitrate(self, session: SessionRecord, now: int) -> LivenessDecision:
        history = list(self.observations.get(session.session_id, ()))
        latest = [
            observation
            for observation in self.latest_by_gateway.values()
            if observation.session_id == session.session_id
        ]
        reasons: List[str] = []
        conflicting: List[str] = []

        latest_activity = max(session.last_activity_at, session.last_return_at or 0)
        idle_ms = max(0, now - latest_activity)
        if session.terminal:
            return LivenessDecision(
                alive=False,
                reasons=["terminal_close_observed"],
                observations=len(history),
            )

        if idle_ms <= self.config.long_idle_timeout_ms:
            reasons.append(f"authoritative_activity_recent:{idle_ms}ms")
            alive = True
        else:
            reasons.append(f"authoritative_idle_exceeds_long_timeout:{idle_ms}ms")
            alive = False

        for observation in latest:
            if not observation.alive:
                conflicting.append(observation.gateway_id)
                reasons.append(
                    f"stale_dead_observation:{observation.gateway_id}:"
                    f"{observation.reason}:idle={observation.idle_ms}"
                )
            else:
                reasons.append(
                    f"alive_observation:{observation.gateway_id}:{observation.reason}"
                )
                alive = True

        # A legacy gateway's aggressive local timer is only an observation.
        # Asymmetric return delay must not become a release authority while a
        # conservative observer or authoritative activity says the flow is up.
        if conflicting and any(
            observation.alive
            for observation in latest
            if observation.gateway_id not in conflicting
        ):
            alive = True
            reasons.append("quorum_conservative_view_wins_over_aggressive_local_ttl")

        if idle_ms <= self.config.long_idle_timeout_ms + self.config.return_grace_ms:
            alive = True
            reasons.append("asymmetric_return_grace_extends_liveness")

        return LivenessDecision(
            alive=alive,
            reasons=reasons,
            conflicting_gateways=sorted(set(conflicting)),
            observations=len(history),
        )

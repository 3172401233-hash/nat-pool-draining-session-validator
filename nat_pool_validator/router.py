from __future__ import annotations

import copy
from typing import TYPE_CHECKING, Optional

from .model import Action, Decision, DropReason, EndpointKey

if TYPE_CHECKING:
    from .cluster import SafeNatCluster
    from .sync import GatewayReplica
    from .state import Binding, SessionRecord


def _decision(
    action: str,
    *,
    reason: str = "",
    ok: bool = False,
    session: Optional["SessionRecord"] = None,
    binding: Optional["Binding"] = None,
    endpoint: Optional[EndpointKey] = None,
    translated=None,
    generation: Optional[int] = None,
    reset_sent: bool = False,
    detail: Optional[dict] = None,
) -> Decision:
    return Decision(
        action=action,
        reason=reason,
        ok=ok,
        matched_session_id=session.session_id if session else None,
        binding_id=binding.binding_id if binding else None,
        endpoint=endpoint or (session.endpoint if session else None),
        translated=translated,
        generation=generation
        if generation is not None
        else (binding.generation if binding else None),
        reset_sent=reset_sent,
        detail=detail or {},
    )


def _reconcile_local(
    cluster: "SafeNatCluster",
    gateway: "GatewayReplica",
    session: "SessionRecord",
    binding: Optional["Binding"],
) -> None:
    if session.session_id not in gateway.sessions:
        gateway.upsert_session(copy.deepcopy(session), copy.deepcopy(binding))
        cluster.metrics.inc("local_table_reconciled")


def _deliver_return(
    cluster: "SafeNatCluster",
    packet,
    gateway: "GatewayReplica",
    session: "SessionRecord",
    binding: Optional["Binding"],
    reason: str,
) -> Decision:
    now = packet.now
    session.touch(now, "return")
    local_session = gateway.sessions.get(session.session_id)
    if local_session is not None:
        local_session.touch(now, "return")
    _reconcile_local(cluster, gateway, session, binding)

    ingress = gateway.gateway_id
    if ingress != session.owner_gateway:
        cluster.metrics.inc("asymmetric_return_recovered")
        reason = f"{reason};asymmetric_ingress={ingress};owner={session.owner_gateway}"
    if gateway.fenced:
        cluster.metrics.inc("fenced_gateway_return_relay")
        reason += ";fenced_replica_relay"

    cluster.metrics.inc("return_delivered")
    return _decision(
        Action.DELIVER_RETURN.value,
        reason=reason,
        ok=True,
        session=session,
        binding=binding,
        translated=session.client_tuple,
        generation=binding.generation if binding else None,
        detail={
            "packet_tuple": packet.tuple.key(),
            "reverse_translated": session.client_tuple.key(),
            "ingress_gateway": ingress,
            "owner_gateway": session.owner_gateway,
        },
    )


def route_packet(cluster: "SafeNatCluster", packet, gateway_id: str) -> Decision:
    gateway = cluster.gateways.get(gateway_id)
    if gateway is None:
        return _decision(
            Action.DROP.value,
            reason=f"unknown_gateway:{gateway_id}",
            endpoint=EndpointKey.from_source(packet.tuple)
            if packet.direction == "out"
            else EndpointKey.from_return_destination(packet.tuple),
        )

    if packet.direction == "out":
        return _route_outbound(cluster, packet, gateway)
    return _route_return(cluster, packet, gateway)


def _route_outbound(cluster: "SafeNatCluster", packet, gateway: "GatewayReplica") -> Decision:
    store = cluster.store
    session = store.session_by_client_tuple(packet.tuple)
    if session is None:
        if "SYN" in packet.flags.upper() and "ACK" not in packet.flags.upper():
            return cluster.open_connection(
                packet, gateway_id=gateway.gateway_id, now=packet.now
            )
        cluster.metrics.inc("outbound_conntrack_miss")
        return _decision(
            Action.DROP.value,
            reason=DropReason.CONNTRACK_MISSING,
            endpoint=EndpointKey.from_source(packet.tuple),
        )

    if session.terminal or session.state in {"closed", "closing"}:
        cluster.metrics.inc("outbound_to_closed_session")
        return _decision(
            Action.DROP.value,
            reason=DropReason.SESSION_CLOSED,
            session=session,
            binding=store.bindings.get(session.endpoint),
        )

    session.touch(packet.now, "out")
    local_session = gateway.sessions.get(session.session_id)
    if local_session is not None:
        local_session.touch(packet.now, "out")
    _reconcile_local(cluster, gateway, session, store.bindings.get(session.endpoint))

    binding = store.bindings.get(session.endpoint)
    same_owner = gateway.gateway_id == session.owner_gateway
    action = (
        Action.FORWARD_OUTBOUND.value
        if same_owner and not gateway.fenced
        else Action.FORWARD_STALE_REPLICA.value
    )
    reason = "current_forwarding_context" if action == Action.FORWARD_OUTBOUND.value else "stale_replica_same_generation"
    cluster.metrics.inc("outbound_forwarded")
    return _decision(
        action,
        reason=reason,
        ok=True,
        session=session,
        binding=binding,
        translated=session.external_tuple,
        detail={"ingress_gateway": gateway.gateway_id, "owner_gateway": session.owner_gateway},
    )


def _route_return(cluster: "SafeNatCluster", packet, gateway: "GatewayReplica") -> Decision:
    store = cluster.store
    returned_tuple = packet.tuple
    endpoint = EndpointKey.from_return_destination(returned_tuple)
    binding = store.bindings.get(endpoint)
    reclaim = store.reclaims.get(endpoint)
    durable_session = store.session_by_return_tuple(returned_tuple)

    if binding is not None:
        current_session = store.get_session(binding.session_id)
        if (
            current_session is not None
            and current_session.return_tuple == returned_tuple
            and binding.expected_return == returned_tuple
        ):
            return _deliver_return(
                cluster, packet, gateway, current_session, binding,
                "current_binding_exact_return",
            )

        cluster.metrics.inc("return_generation_mismatch")

        if reclaim is not None:
            old_session = store.get_session(reclaim.session_id)
            if old_session is not None and old_session.return_tuple == returned_tuple:
                cluster.metrics.inc("old_generation_return_routed")
                return _deliver_return(
                    cluster, packet, gateway, old_session, None,
                    f"old_generation_reclaim:{reclaim.generation}",
                )

        if durable_session is not None and durable_session.return_tuple == returned_tuple:
            cluster.metrics.inc("durable_session_return_recovered")
            return _deliver_return(
                cluster, packet, gateway, durable_session, binding,
                "durable_session_exact_return",
            )

        cluster.metrics.inc("return_unmatched_rejected")
        return _decision(
            Action.DROP.value,
            reason=DropReason.GENERATION_MISMATCH,
            endpoint=endpoint,
            binding=binding,
            detail={
                "packet_tuple": returned_tuple.key(),
                "current_return": binding.expected_return.key()
                if binding.expected_return
                else None,
            },
        )

    if reclaim is not None:
        old_session = store.get_session(reclaim.session_id)
        if old_session is not None and old_session.return_tuple == returned_tuple:
            cluster.metrics.inc("old_generation_return_routed")
            return _deliver_return(
                cluster, packet, gateway, old_session, None,
                f"reclaim_tombstone:{reclaim.state}:gen={reclaim.generation}",
            )
        cluster.metrics.inc("return_unmatched_rejected")
        return _decision(
            Action.DROP.value,
            reason=DropReason.UNMATCHED_RETURN_FLOW,
            endpoint=endpoint,
            generation=reclaim.generation,
            detail={"packet_tuple": returned_tuple.key()},
        )

    if durable_session is not None:
        cluster.metrics.inc("expired_local_context_recovered")
        return _deliver_return(
            cluster, packet, gateway, durable_session, None,
            "authoritative_session_recovery_after_local_expiry",
        )

    cluster.metrics.inc("return_without_context_dropped")
    return _decision(
        Action.DROP.value,
        reason=DropReason.NO_BINDING,
        endpoint=endpoint,
        detail={"packet_tuple": returned_tuple.key()},
    )

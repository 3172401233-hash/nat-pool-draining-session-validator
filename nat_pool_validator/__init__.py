"""NAT pool draining and cross-gateway session safety validator.

The package is a deterministic, offline reference plane.  It models the safety
protocol required by a rolling NAT gateway upgrade, address-pool shrink and
primary/standby switch rather than sending real packets.
"""

from .model import (
    Action,
    BindingState,
    Decision,
    DropReason,
    EndpointKey,
    EventType,
    NatConfig,
    Packet,
    PoolAddressState,
    Protocol,
    SessionState,
    Tuple5,
)
from .cluster import SafeNatCluster
from .acceptance import run_acceptance, run_campaign

__all__ = [
    "Action",
    "BindingState",
    "Decision",
    "DropReason",
    "EndpointKey",
    "EventType",
    "NatConfig",
    "Packet",
    "PoolAddressState",
    "Protocol",
    "SafeNatCluster",
    "SessionState",
    "Tuple5",
    "run_acceptance",
    "run_campaign",
]

__version__ = "1.0.0"

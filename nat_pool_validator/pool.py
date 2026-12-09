from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from .model import EndpointKey, NatConfig, PoolAddressState
from .state import StateStore


@dataclass
class PoolAddress:
    ip: str
    port_start: int
    port_end: int
    state: str = PoolAddressState.ACTIVE.value
    generation: int = 1

    @property
    def port_count(self) -> int:
        return self.port_end - self.port_start + 1


class PoolManager:
    """Pool generation and O(1)-ish deterministic endpoint allocation."""

    def __init__(
        self,
        config: NatConfig,
        addresses: Dict[str, Tuple[int, int]],
        generation: int = 1,
    ) -> None:
        self.config = config
        self.generation = generation
        self.addresses: Dict[str, PoolAddress] = {
            ip: PoolAddress(ip=ip, port_start=start, port_end=end, generation=generation)
            for ip, (start, end) in addresses.items()
        }
        self.cursor: Dict[str, int] = {
            ip: range_start for ip, (range_start, _) in addresses.items()
        }

    def apply_generation(self, active_ips: List[str], generation: int, now: int) -> None:
        active_set = set(active_ips)
        if len(active_set) != len(active_ips):
            raise ValueError("pool generation contains duplicate addresses")
        self.generation = generation
        for ip, address in self.addresses.items():
            address.generation = generation
            if ip in active_set:
                address.state = PoolAddressState.ACTIVE.value
            elif address.state == PoolAddressState.ACTIVE.value:
                # Removed from the new allocation set but still pinned by
                # existing sessions until their guarded reclaim completes.
                address.state = PoolAddressState.DRAINING.value

    def active_addresses(self) -> List[PoolAddress]:
        return [
            address
            for address in sorted(self.addresses.values(), key=lambda item: item.ip)
            if address.state == PoolAddressState.ACTIVE.value
        ]

    def get(self, ip: str) -> Optional[PoolAddress]:
        return self.addresses.get(ip)

    def address_has_context(self, ip: str, store: StateStore) -> bool:
        for key in store.bindings:
            if key.ip == ip:
                return True
        for key in store.reclaims:
            if key.ip == ip:
                return True
        return False

    def retire_empty_addresses(self, store: StateStore, now: int) -> List[str]:
        retired: List[str] = []
        for address in self.addresses.values():
            if (
                address.state == PoolAddressState.DRAINING.value
                and not self.address_has_context(address.ip, store)
            ):
                address.state = PoolAddressState.RETIRED.value
                retired.append(address.ip)
        return retired

    def _candidate_port(self, address: PoolAddress) -> int:
        span = address.port_count
        start = self.cursor[address.ip]
        offset = (start - address.port_start) % span
        port = address.port_start + (offset % span)
        self.cursor[address.ip] = address.port_start + ((port - address.port_start + 1) % span)
        return port

    def allocate(
        self,
        protocol: str,
        store: StateStore,
        now: int,
        preferred: Optional[EndpointKey] = None,
    ) -> Tuple[EndpointKey, PoolAddress]:
        if preferred is not None:
            address = self.addresses.get(preferred.ip)
            if address is None:
                from .model import EndpointUnavailable

                raise EndpointUnavailable(f"unknown pool address {preferred.ip}")
            if address.state != PoolAddressState.ACTIVE.value:
                from .model import EndpointUnavailable, DropReason

                raise EndpointUnavailable(
                    f"{DropReason.OLD_POOL_ADDRESS}: {preferred.ip} "
                    f"state={address.state}"
                )
            if not address.port_start <= preferred.port <= address.port_end:
                from .model import EndpointUnavailable

                raise EndpointUnavailable(
                    f"port {preferred.port} outside range for {preferred.ip}"
                )
            if store.endpoint_reserved(preferred):
                from .model import EndpointUnavailable

                raise EndpointUnavailable(
                    f"endpoint {preferred.key()} still has active or "
                    "quarantined forwarding context"
                )
            return preferred, address

        last_error: Optional[Exception] = None
        for address in self.active_addresses():
            for _ in range(address.port_count):
                port = self._candidate_port(address)
                key = EndpointKey(protocol, address.ip, port)
                if not store.endpoint_reserved(key):
                    return key, address
            last_error = RuntimeError(f"address {address.ip} port range exhausted")

        from .model import EndpointUnavailable

        raise EndpointUnavailable(
            f"no allocatable external endpoint: {last_error or 'no active pool'}"
        )

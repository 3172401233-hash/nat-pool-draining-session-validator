import random
import unittest

from nat_pool_validator.cluster import SafeNatCluster
from nat_pool_validator.model import (
    Action,
    EndpointKey,
    NatConfig,
    Packet,
    Tuple5,
)
from nat_pool_validator.scenario import NEW_POOL_IPS, OLD_POOL_IPS


def syn_packet(client_port=40001, client_ip="10.0.0.1", server_ip="198.51.100.10", server_port=443, now=0):
    return Packet(
        packet_id=f"syn-{client_port}",
        direction="out",
        tuple=Tuple5("tcp", client_ip, client_port, server_ip, server_port),
        now=now,
        flags="SYN",
        ingress_gateway="gw-a",
    )


class SafetyProtocolTests(unittest.TestCase):
    def setUp(self):
        self.config = NatConfig(
            sync_delay_min_ms=0,
            sync_delay_max_ms=0,
            reclaim_guard_ms=2_000,
            tombstone_ttl_ms=6_000,
        )
        self.cluster = SafeNatCluster(
            self.config,
            rng=random.Random(76307),
            pools={
                "203.0.113.10": (30000, 39999),
                "203.0.113.12": (30000, 39999),
            },
        )

    def test_one_endpoint_has_one_active_context_and_reuse_is_blocked(self):
        first = self.cluster.handle_packet(syn_packet(), "gw-a")
        self.assertTrue(first.ok)
        endpoint = first.endpoint

        collision = syn_packet(client_port=40002, client_ip="10.0.0.2")
        blocked = self.cluster.attempt_endpoint_reuse(
            endpoint, collision, "gw-a", now=10
        )
        self.assertEqual(blocked.action, Action.BLOCKED.value)
        self.assertEqual(
            self.cluster.store.bindings[endpoint].session_id,
            first.matched_session_id,
        )
        self.assertEqual(len(self.cluster.store.bindings), 1)

    def test_pool_shrink_excludes_old_address_from_new_allocations(self):
        self.cluster.apply_pool_generation(["203.0.113.12"], 2, now=100)
        self.assertEqual(
            [address.ip for address in self.cluster.pools.active_addresses()],
            ["203.0.113.12"],
        )
        decision = self.cluster.handle_packet(syn_packet(), "gw-b")
        self.assertTrue(decision.ok)
        self.assertIn(decision.endpoint.ip, NEW_POOL_IPS)

        old_endpoint = EndpointKey("tcp", OLD_POOL_IPS[0], 31001)
        blocked = self.cluster.attempt_endpoint_reuse(
            old_endpoint, syn_packet(client_port=40003), "gw-b", now=200
        )
        self.assertEqual(blocked.action, Action.BLOCKED.value)
        self.assertIn("old_pool_address", blocked.reason)

    def test_aggressive_gateway_expiry_cannot_release_healthy_session(self):
        client = Tuple5("tcp", "10.0.0.10", 40010, "198.51.100.10", 443)
        external = Tuple5("tcp", "203.0.113.12", 31010, "198.51.100.10", 443)
        session_id = "long-victim"
        self.cluster.register_session(
            session_id=session_id,
            client_tuple=client,
            external_tuple=external,
            owner_gateway="gw-a",
            now=0,
            publish=False,
        )
        arbitration = self.cluster.report_liveness(
            "gw-a", session_id, 4_000, False,
            "legacy-aggressive-local-idle-timeout", 2_500,
        )
        self.assertTrue(arbitration.alive)
        release = self.cluster.request_release(
            session_id, "gw-a", 4_000, "legacy-aggressive-idle-expiry"
        )
        self.assertEqual(release.action, Action.BLOCKED.value)
        self.assertIn(session_id, self.cluster.store.sessions)
        self.assertIn(external and EndpointKey.from_source(external), self.cluster.store.bindings)

    def test_asymmetric_return_after_migration_is_delivered_to_original_flow(self):
        client = Tuple5("tcp", "10.0.0.20", 40020, "198.51.100.11", 443)
        external = Tuple5("tcp", "203.0.113.12", 31020, "198.51.100.11", 443)
        session_id = "long-asymmetric"
        session, binding = self.cluster.register_session(
            session_id=session_id,
            client_tuple=client,
            external_tuple=external,
            owner_gateway="gw-a",
            now=0,
            publish=False,
        )
        self.cluster.migrate_session(
            session_id, "gw-b", now=1_000, delay_ms=5_000
        )
        return_packet = Packet(
            packet_id="late-return",
            direction="return",
            tuple=external.reverse(),
            now=2_000,
            flags="ACK",
            ingress_gateway="gw-a",
        )
        decision = self.cluster.handle_packet(return_packet, "gw-a")
        self.assertTrue(decision.ok, decision.reason)
        self.assertEqual(decision.matched_session_id, session_id)
        self.assertEqual(decision.translated, client)
        self.assertGreater(
            self.cluster.metrics.counters.get("asymmetric_return_recovered", 0), 0
        )

        self.cluster.pump_sync(6_000)
        self.assertEqual(self.cluster.pending_migrations, {})
        self.assertEqual(
            self.cluster.store.bindings[binding.key].owner_gateway, "gw-b"
        )

    def test_guarded_recycle_allows_same_endpoint_with_new_generation(self):
        client = Tuple5("tcp", "10.0.0.30", 40030, "198.51.100.12", 443)
        external = Tuple5("tcp", "203.0.113.12", 31030, "198.51.100.12", 443)
        endpoint = EndpointKey.from_source(external)
        self.cluster.register_session(
            session_id="old-closed",
            client_tuple=client,
            external_tuple=external,
            owner_gateway="gw-b",
            now=0,
            publish=False,
        )
        self.cluster.close_session("old-closed", 1_000, "fin")
        blocked_early = self.cluster.attempt_endpoint_reuse(
            endpoint,
            syn_packet(client_port=40031, client_ip="10.0.0.31", server_ip="198.51.100.12"),
            "gw-b",
            now=2_000,
        )
        self.assertEqual(blocked_early.action, Action.BLOCKED.value)

        self.cluster.tick(6_999)
        self.assertIn(endpoint, self.cluster.store.reclaims)
        self.cluster.tick(7_000)
        self.assertNotIn(endpoint, self.cluster.store.reclaims)

        reused = self.cluster.attempt_endpoint_reuse(
            endpoint,
            syn_packet(client_port=40031, client_ip="10.0.0.31", server_ip="198.51.100.12"),
            "gw-b",
            now=7_001,
        )
        self.assertTrue(reused.ok, reused.reason)
        self.assertEqual(reused.generation, 2)

    def test_mismatched_generation_return_is_not_delivered_to_current_flow(self):
        old_client = Tuple5("tcp", "10.0.0.40", 40040, "198.51.100.20", 80)
        old_external = Tuple5("tcp", "203.0.113.12", 31040, "198.51.100.20", 80)
        endpoint = EndpointKey.from_source(old_external)
        self.cluster.register_session(
            session_id="old-flow",
            client_tuple=old_client,
            external_tuple=old_external,
            owner_gateway="gw-b",
            now=0,
            publish=False,
        )
        self.cluster.close_session("old-flow", 0)
        self.cluster.tick(7_000)
        new_client = Tuple5("tcp", "10.0.0.41", 40041, "198.51.100.21", 80)
        new_external = Tuple5("tcp", "203.0.113.12", 31040, "198.51.100.21", 80)
        self.cluster.register_session(
            session_id="new-flow",
            client_tuple=new_client,
            external_tuple=new_external,
            owner_gateway="gw-b",
            now=7_001,
            publish=False,
        )
        old_return = Packet(
            packet_id="old-return",
            direction="return",
            tuple=old_external.reverse(),
            now=8_000,
            ingress_gateway="gw-b",
        )
        decision = self.cluster.handle_packet(old_return, "gw-b")
        self.assertTrue(decision.ok)
        self.assertEqual(decision.matched_session_id, "old-flow")
        self.assertEqual(decision.translated, old_client)


if __name__ == "__main__":
    unittest.main()

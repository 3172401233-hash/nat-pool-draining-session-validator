import unittest

from nat_pool_validator.bounded import MemoryBudget
from nat_pool_validator.model import NatConfig, SyncBacklogLimit
from nat_pool_validator.sync import SyncFabric


class BoundedLimitsTests(unittest.TestCase):
    def test_memory_budget_hard_caps(self):
        budget = MemoryBudget(max_entries=2, max_bytes=100)
        budget.reserve(40)
        budget.reserve(40)
        with self.assertRaises(Exception):
            budget.reserve(1)
        budget.release(40)
        budget.reserve(40)
        with self.assertRaises(Exception):
            budget.reserve(10)
        self.assertEqual(budget.high_entries, 2)
        self.assertEqual(budget.high_bytes, 80)

    def test_sync_backlog_hard_cap(self):
        config = NatConfig(max_sync_backlog=3, sync_delay_min_ms=0, sync_delay_max_ms=0)
        fabric = SyncFabric(config)
        fabric.add_gateway("gw-a")
        fabric.publish("session_upsert", {"n": 1}, 0, ["gw-a"], delay_ms=100)
        fabric.publish("session_upsert", {"n": 2}, 0, ["gw-a"], delay_ms=100)
        fabric.publish("session_upsert", {"n": 3}, 0, ["gw-a"], delay_ms=100)
        with self.assertRaises(SyncBacklogLimit):
            fabric.publish("session_upsert", {"n": 4}, 0, ["gw-a"], delay_ms=100)
        deliveries = fabric.drain_due(100)
        self.assertEqual(len(deliveries), 3)
        self.assertEqual(fabric.backlog_size(), 0)

    def test_config_thresholds_are_validated(self):
        with self.assertRaises(ValueError):
            NatConfig(max_sync_backlog=0).validate()
        with self.assertRaises(ValueError):
            NatConfig(retention_min=1.5).validate()


if __name__ == "__main__":
    unittest.main()

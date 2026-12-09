import unittest

from nat_pool_validator.acceptance import run_safe_campaign
from nat_pool_validator.baseline import run_naive_campaign
from nat_pool_validator.performance import benchmark_setup
from nat_pool_validator.scenario import generate_plan


class CampaignAcceptanceTests(unittest.TestCase):
    def test_small_campaign_meets_all_safety_gates(self):
        plan = generate_plan(
            seed=76307,
            long_session_count=48,
            new_connection_count=60,
        )
        result = run_safe_campaign(plan)
        self.assertTrue(result["passed"], result["safety_failures"])
        self.assertGreaterEqual(result["retention"], 0.995)
        self.assertEqual(result["misdeliveries"], 0)
        self.assertEqual(result["resets"], 0)
        self.assertIsNotNone(result["convergence_elapsed_ms"])
        self.assertLessEqual(result["convergence_elapsed_ms"], 30_000)
        self.assertLessEqual(
            result["sync_backlog_high"],
            result["limits"]["max_sync_backlog"],
        )
        self.assertLessEqual(
            result["pending_reclaim_high"],
            result["limits"]["max_pending_reclaims"],
        )
        self.assertLessEqual(
            result["table_bytes_high"],
            result["limits"]["max_table_bytes"],
        )
        self.assertGreater(result["asymmetric_return_recovered"], 0)

    def test_naive_plane_reproduces_collision_failure(self):
        plan = generate_plan(
            seed=76307,
            long_session_count=48,
            new_connection_count=60,
        )
        naive = run_naive_campaign(plan)
        self.assertGreater(naive["misdeliveries"], 0)
        self.assertGreater(naive["resets"], 0)
        self.assertLess(naive["retention"], 0.995)

    def test_setup_p99_overhead_gate(self):
        benchmark = benchmark_setup(samples=300, warmup=50)
        self.assertTrue(benchmark["passed"], benchmark)
        self.assertLessEqual(benchmark["p99_overhead_ratio"], 1.10)


if __name__ == "__main__":
    unittest.main()

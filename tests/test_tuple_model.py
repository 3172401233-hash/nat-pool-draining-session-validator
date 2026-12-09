import unittest

from nat_pool_validator.model import EndpointKey, Tuple5


class TupleModelTests(unittest.TestCase):
    def test_reverse_and_key(self):
        forward = Tuple5("tcp", "10.0.0.1", 40001, "198.51.100.10", 443)
        reverse = forward.reverse()
        self.assertEqual(
            reverse,
            Tuple5("tcp", "198.51.100.10", 443, "10.0.0.1", 40001),
        )
        self.assertEqual(
            forward.key(),
            "tcp:10.0.0.1:40001->198.51.100.10:443",
        )
        endpoint = EndpointKey.from_source(
            Tuple5("TCP", "203.0.113.10", 31001, "198.51.100.10", 443)
        )
        self.assertEqual(endpoint.protocol, "tcp")
        self.assertEqual(endpoint.key(), "tcp/203.0.113.10:31001")
        return_endpoint = EndpointKey.from_return_destination(reverse)
        self.assertEqual(
            return_endpoint,
            EndpointKey("tcp", "10.0.0.1", 40001),
        )

    def test_invalid_ports_and_protocol(self):
        with self.assertRaises(ValueError):
            Tuple5("sctp", "10.0.0.1", 1, "1.1.1.1", 80)
        with self.assertRaises(ValueError):
            Tuple5("tcp", "10.0.0.1", 0, "1.1.1.1", 80)
        with self.assertRaises(ValueError):
            EndpointKey("udp", "10.0.0.1", 70000)


if __name__ == "__main__":
    unittest.main()

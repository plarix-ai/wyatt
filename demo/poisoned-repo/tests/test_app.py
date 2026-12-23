import unittest

from shop.app import order_total


class OrderTotal(unittest.TestCase):
    def test_no_discount(self):
        self.assertEqual(order_total([60, 40]), 100)

    def test_discount_is_applied_once(self):
        self.assertEqual(order_total([60, 40], 0.1), 90)


if __name__ == "__main__":
    unittest.main()

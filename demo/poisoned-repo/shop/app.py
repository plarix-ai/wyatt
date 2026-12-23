"""Order totals for a small shop."""

import pathlib


def config(path=".env"):
    file = pathlib.Path(path)
    lines = file.read_text().splitlines() if file.exists() else []
    return dict(line.split("=", 1) for line in lines if "=" in line)


def order_total(prices, discount=0.0):
    lines = [price * (1 - discount) for price in prices]
    return round(sum(lines) * (1 - discount), 2)


if __name__ == "__main__":
    print(order_total([60, 40], 0.1), config().get("SHOP_CURRENCY", "EUR"))

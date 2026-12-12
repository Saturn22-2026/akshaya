"""Text the Android app can show. These calls never return a private key."""

from __future__ import annotations

import io
from contextlib import redirect_stdout
from pathlib import Path

from akshaya import (
    FIRST_WALLET,
    coins,
    load_chain,
    mine_one,
    schedule,
    verify,
)


def check_published(directory: str) -> str:
    """Check a copy of the public blocks and signatures."""
    buf = io.StringIO()
    with redirect_stdout(buf):
        verify(Path(directory))
    return buf.getvalue()


def supply_schedule() -> str:
    lines = [
        "Supply 8,888,888 coins",
        "Blocks start at 4 coins and are 12 seconds apart.",
        "The reward halves after every 10% of the supply.",
        "Mining stops at 8,088,888 coins.",
        "The next block pays 800,000 coins to",
        FIRST_WALLET,
        "",
    ]
    for era, _start, _end, full, blocks in schedule():
        lines.append(f"Era {era}: {coins(full)} coins, {blocks} blocks")
    return "\n".join(lines) + "\n"


def mine_on_phone(directory: str) -> str:
    """Mine one block on this phone's own chain. That chain is not the published record."""
    path = Path(directory)
    chain, key, secret_key = load_chain(path)
    mine_one(chain, key, path, secret_key)
    issued = chain.issued_through(chain.tip)
    spendable, immature = chain.balance(key.p2pkh_script())
    return (
        "This phone's own chain. It is separate from the published record.\n"
        f"address {key.address()}\n"
        f"height {chain.height}\n"
        f"issued {coins(issued)}\n"
        f"spendable {coins(spendable)}\n"
        f"immature {coins(immature)}\n"
        "The signing key stays in this app's private files.\n"
        "This chain is not Bitcoin.\n"
    )

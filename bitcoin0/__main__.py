"""Show the real genesis block, then mine and spend on a local chain with the same rules."""

from .block import GENESIS_HASH, GENESIS_MERKLE, GENESIS_TIME, Block, mine_nonce, satoshi_genesis_block
from .chain import COINBASE_MATURITY, SUBSIDY_HALVING, ConsensusError, Chain
from .crypto import ecdsa_sign, ecdsa_verify
from .tx import COIN, Transaction, TxIn, TxOut
from .wallet import Key

# Uncompressed public key of private key 1. The 2009 client did not compress keys.
PUZZLE_ADDRESS = "1EHNa6Q4Jz2uvNExL497mE43ikXhwF6kZm"
# 50 BTC, halved every 210,000 blocks, until the shift drops the subsidy to zero.
ISSUED_SATS = 2_099_999_997_690_000


def _expect_reject(action, text: str) -> None:
    try:
        action()
    except ConsensusError as exc:
        if text not in str(exc):
            raise SystemExit(f"expected {text!r}, got {exc}") from exc
    else:
        raise SystemExit(f"accepted a block that breaks the rule: {text}")


def _issued_supply() -> int:
    total = 0
    reward = 50 * COIN
    for _ in range(64):
        total += reward * SUBSIDY_HALVING
        reward >>= 1
    return total


def _mine(chain: Chain, script: bytes, height: int, start: int, txs=None, parent=None) -> None:
    when = start + height * 600
    chain.mine_to(script, txs=txs, timestamp=when, now=when, parent=parent)


def _check_rules() -> None:
    if _issued_supply() != ISSUED_SATS:
        raise SystemExit("subsidy does not sum to the 21 million BTC schedule")
    puzzle = Key(1)
    if puzzle.address() != PUZZLE_ADDRESS:
        raise SystemExit("private key 1 did not produce the known pay-to-pubkey-hash address")
    digest = b"\x11" * 32
    if not ecdsa_verify(puzzle.pubkey, digest, ecdsa_sign(puzzle.secret, digest)):
        raise SystemExit("secp256k1 signature did not verify")

    miner = Key(1)
    other = Key(2)
    chain = Chain()
    start = GENESIS_TIME
    chain.mine_to(miner.p2pkh_script(), timestamp=start, now=start)
    _expect_reject(
        lambda: chain.mine_to(miner.p2pkh_script(), timestamp=start, now=start + 10_000),
        "median",
    )
    _expect_reject(
        lambda: chain.mine_to(miner.p2pkh_script(), timestamp=start + 3 * 60 * 60, now=start),
        "future",
    )

    for height in range(1, COINBASE_MATURITY):
        _mine(chain, miner.p2pkh_script(), height, start)
    spendable, immature = chain.balance(miner.p2pkh_script())
    if spendable != 50 * COIN or immature != (COINBASE_MATURITY - 1) * 50 * COIN:
        raise SystemExit("coinbase maturity did not free the genesis reward at 100 blocks")

    payment = chain.create_payment(miner, other.p2pkh_script(), 10 * COIN)
    _mine(chain, miner.p2pkh_script(), COINBASE_MATURITY, start, txs=[payment])
    _expect_reject(
        lambda: _mine(chain, miner.p2pkh_script(), COINBASE_MATURITY + 1, start, txs=[payment]),
        "not available",
    )

    fresh = next(
        (txid, index, entry)
        for (txid, index), entry in chain.utxo.items()
        if entry.coinbase and chain.height + 1 - entry.height < COINBASE_MATURITY
    )
    txid, index, entry = fresh
    immature_tx = Transaction([TxIn(txid, index)], [TxOut(entry.value, other.p2pkh_script())])
    miner.sign(immature_tx, 0, entry.script)
    _expect_reject(
        lambda: _mine(chain, miner.p2pkh_script(), COINBASE_MATURITY + 2, start, txs=[immature_tx]),
        "not mature",
    )

    locked = chain.create_payment(miner, other.p2pkh_script(), COIN)
    locked.locktime = chain.height + 10
    for inp in locked.inputs:
        inp.sequence = 0
    for i, inp in enumerate(locked.inputs):
        prev = chain.utxo[(inp.prev_hash, inp.prev_index)]
        miner.sign(locked, i, prev.script)
    _expect_reject(
        lambda: _mine(chain, miner.p2pkh_script(), COINBASE_MATURITY + 3, start, txs=[locked]),
        "not final",
    )

    # Equal work keeps the tip. More work replaces it, and the abandoned coins disappear.
    side = Chain()
    first = side.mine_to(miner.p2pkh_script(), timestamp=start, now=start)
    main = side.mine_to(miner.p2pkh_script(), timestamp=start + 600, now=start + 600)
    rival = side.mine_to(
        other.p2pkh_script(), timestamp=start + 601, now=start + 601, parent=first.hash()
    )
    if side.tip != main.hash():
        raise SystemExit("a tie in chain work replaced the tip")
    side.mine_to(other.p2pkh_script(), timestamp=start + 1200, now=start + 1200, parent=rival.hash())
    if side.tip == main.hash():
        raise SystemExit("more work did not become the active chain")
    # The shared genesis still pays the miner. The abandoned block's coins are gone.
    if side.balance(miner.p2pkh_script()) != (0, 50 * COIN):
        raise SystemExit("reorg kept coins from the lighter fork")
    if side.balance(other.p2pkh_script()) != (0, 100 * COIN):
        raise SystemExit("reorg did not move the coins to the heavier fork")

    # The 2009 retarget looks back 2015 steps, once every 2016 blocks.
    retarget = Chain()
    for height in range(2016):
        _mine(retarget, miner.p2pkh_script(), height, start)
    before = retarget.blocks[retarget.tip].block.bits
    if retarget.expected_bits(retarget.tip) == before:
        raise SystemExit("difficulty did not retarget at block 2016")
    bad = Block(
        retarget.blocks[retarget.tip].block.transactions,
        retarget.tip,
        start + 2016 * 600,
        0x2100FFFF,
    )
    mine_nonce(bad)
    _expect_reject(lambda: retarget.add(bad, now=start + 2016 * 600), "unexpected difficulty")


def main() -> None:
    genesis = satoshi_genesis_block()
    print("Satoshi genesis block")
    print(f"  hash        {genesis.hash_hex()}")
    print(f"  expected    {GENESIS_HASH}")
    print(f"  merkle      {genesis.merkle()[::-1].hex()}")
    print(f"  expected    {GENESIS_MERKLE}")
    print(f"  proof valid {genesis.proof_valid()}")
    if genesis.hash_hex() != GENESIS_HASH or genesis.merkle()[::-1].hex() != GENESIS_MERKLE:
        raise SystemExit("genesis block does not match the real Bitcoin chain")
    if not genesis.proof_valid():
        raise SystemExit("genesis proof of work failed")

    _check_rules()

    miner = Key.generate()
    receiver = Key.generate()
    chain = Chain()
    print()
    print("Local chain, original rules, easy proof-of-work target")
    print(f"  miner    {miner.address()}")
    print(f"  receiver {receiver.address()}")
    chain.mine_to(miner.p2pkh_script())
    for _ in range(COINBASE_MATURITY - 1):
        chain.mine_to(miner.p2pkh_script())
    spendable, immature = chain.balance(miner.p2pkh_script())
    print(f"  height {chain.height}, mature {spendable / COIN:.8f} BTC, immature {immature / COIN:.8f} BTC")

    payment = chain.create_payment(miner, receiver.p2pkh_script(), 10 * COIN)
    chain.mine_to(miner.p2pkh_script(), txs=[payment])
    miner_spendable, _ = chain.balance(miner.p2pkh_script())
    receiver_spendable, receiver_immature = chain.balance(receiver.p2pkh_script())
    print(f"  paid 10 BTC in block {chain.height}")
    print(f"  miner balance    {miner_spendable / COIN:.8f} BTC")
    print(f"  receiver balance {receiver_spendable / COIN:.8f} BTC (immature {receiver_immature / COIN:.8f})")
    print(f"  lifetime subsidy {ISSUED_SATS / COIN:.8f} BTC")


if __name__ == "__main__":
    main()

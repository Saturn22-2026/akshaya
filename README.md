# Akshaya Coin

A local chain you can run and check on your own computer. It is not Bitcoin, and it has no public network.

The supply is 8,888,888 coins. Blocks are 12 seconds apart and start at 4 coins. The reward halves after every 10% of the supply. Mining stops at 8,088,888 coins. The next block pays the remaining 800,000 coins to the first wallet, `1GEmppXwPCgnywdqKYGSbq9TyVXVaxVWEY`.

Each saved block is signed with ML-DSA-65. Anyone can check the chain with the public files alone.

```powershell
python akshaya.py verify
python akshaya.py schedule
python akshaya.py mine
```

Copy the `.blk` files, the `.sig` files, and `dilithium.pub`, then run `verify`. The spending key and `dilithium.sk` are not part of that check.

Install the signature library with `python -m pip install -r requirements.txt`.

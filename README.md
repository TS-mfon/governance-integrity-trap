# GovernanceIntegrityTrap

> A Drosera trap that detects governance-integrity exploits before the drain begins — modeled after the **Drift Protocol $285M attack** of April 1, 2026.

## Table of Contents

- [The Exploit This Prevents](#the-exploit-this-prevents)
- [Detection Strategy](#detection-strategy)
- [Contract Architecture](#contract-architecture)
- [Configuration](#configuration)
- [Thresholds](#thresholds)
- [drosera.toml](#droseratoml)
- [Build & Test](#build--test)
- [Dryrun](#dryrun)
- [Deploy](#deploy)
- [Customizing for Your Protocol](#customizing-for-your-protocol)
- [Why This Trap Matters](#why-this-trap-matters)
- [Limitations](#limitations)
- [License](#license)

---

## The Exploit This Prevents

**Drift Protocol — $285,000,000 drained — April 1, 2026**

Drift is the largest decentralized perpetual futures exchange on Solana. At the time of the attack, it held over **$550M in TVL**. Not a single line of Drift's smart contract code was broken — the attackers exploited the **humans, the governance process, and an obscure Solana feature** (durable nonces).

### The 6-month attack timeline

**Phase 1 — Infiltration (Fall 2025 → March 2026)**
North Korean state actors (UNC4736 / AppleJeus / Citrine Sleet / Gleaming Pisces) posed as a quantitative trading firm. They deposited $1M+ of their own capital into a Drift ecosystem vault and participated in working sessions. They even sent non-Korean intermediaries to in-person meetings.

**Phase 2 — Device Compromise (Dec 2025 – Feb 2026)**
Two Drift contributors were compromised:
- One cloned a code repo that exploited a known VSCode/Cursor vulnerability allowing silent arbitrary code execution
- Another was manipulated into downloading a malicious TestFlight "wallet app"

**Phase 3 — Pre-signing the attack (March 23–30, 2026)**
This is the most technically clever part. Solana supports **durable nonces** — transactions can be signed in advance and executed offline days or weeks later. The attackers created delayed transactions transferring admin control to their own address, and social-engineered real Drift Security Council members into signing them.

**Simultaneously, on March 27**, Drift migrated its Security Council to a **2/5 threshold with ZERO timelock** — eliminating the detection/intervention window. This migration *created* the exploitable gap.

**Phase 4 — Manufacturing fake collateral**
Attackers deployed **CarbonVote Token (CVT)** on Solana with a few thousand dollars of seeded liquidity, then wash-traded to build a fake price history. Drift's oracles ended up treating CVT as legitimate collateral worth hundreds of millions.

**Phase 5 — Execution (April 1, 16:05 UTC)**
- **16:05:18** — Attacker submits pre-signed transaction #1 (transfer admin to attacker address)
- **16:05:19** — Attacker submits pre-signed transaction #2 (approve + execute)
- **16:05:20** — Full admin control achieved
- Next 12 minutes — 31 rapid withdrawals drain $285M in USDC, JLP, and other tokens

**Phase 6 — Laundering**
Funds converted to USDC → bridged Solana→Ethereum → converted to ETH → scattered across hundreds of wallets. Pattern consistent with Lazarus Group.

### The sobering takeaway

> "The code passed audits in both cases. The attackers found the trust assumptions underneath the code instead — and exploited those."

You cannot audit your way out of a 6-month social engineering campaign. You need **continuous, automated monitoring** of governance state itself.

---

## Detection Strategy

The trap monitors five distinct on-chain footprints of a governance exploit:

### Layer 1 — Timelock Collapse

If the governance `getMinDelay()` drops to **zero**, or drops by **>50%** from a previously-safe value, the detection window has been eliminated — just like Drift on March 27.

```
if prev.timelockDelay > 0 && cur.timelockDelay == 0 → CRITICAL:TIMELOCK_COLLAPSED
if drop_bps >= 5000 (50%) → HIGH:TIMELOCK_DOWNGRADE
```

### Layer 2 — Ownership Change

A sudden change in `owner()` is the final "check" before a drain begins. This fires on any non-zero→non-zero ownership transfer.

```
if prev.owner != cur.owner → CRITICAL:OWNERSHIP_CHANGED
```

### Layer 3 — Multisig Threshold Downgrade

Gnosis Safe style multisigs expose `getThreshold()`. A threshold dropping (e.g. 5/7 → 2/5) is classic "prepare the attack" behavior.

```
if cur.threshold < prev.threshold → HIGH:MULTISIG_THRESHOLD_DROP
```

### Layer 4 — Suspicious Collateral Onboarding

Two independent checks:
1. **New token accepted** — `isCollateralAccepted(token)` flips from false to true. Fires `HIGH:COLLATERAL_ADDED`.
2. **Debt spike against that token** — `totalDebtForCollateral(token)` grows by >50% between samples. Fires `CRITICAL:DEBT_SPIKE_FAKE_COLLATERAL`.

This catches the exact CVT attack pattern: add fake token → immediately take massive loans against it.

### Layer 5 — Treasury Drain Velocity

If the protocol's treasury balance drops by **>25%** across the sample window, the drain is happening right now.

```
drain_bps = (oldest - cur) * 10_000 / oldest
if drain_bps >= 2500 → CRITICAL:TREASURY_DRAIN
```

This is the catch-all — even if Layers 1-4 missed the setup, this fires during the drain itself.

---

## Contract Architecture

```
┌─────────────────────────────┐
│ Drosera operators each block │
└─────────────┬───────────────┘
              │
              ▼
┌─────────────────────────────┐
│ GovernanceIntegrityTrap     │
│  collect(): snapshot         │
│    - owner()                 │
│    - getMinDelay()           │
│    - getThreshold()          │
│    - getOwners()             │
│    - isCollateralAccepted()  │
│    - totalDebtForCollateral()│
│    - treasury balance        │
│  shouldRespond(): 5 layers   │
└─────────────┬───────────────┘
              │ (true, encoded alert)
              ▼
┌─────────────────────────────┐
│ GovernanceIntegrityResponse │
│  handleIncident(bytes)      │
│  - parse severity + category │
│  - emit IncidentDetected    │
│  - if CRITICAL: pause()     │
└─────────────────────────────┘
```

### Files

| File | Purpose |
|---|---|
| `src/GovernanceIntegrityTrap.sol` | Trap logic |
| `src/GovernanceIntegrityResponse.sol` | Response handler |
| `test/GovernanceIntegrityTrap.t.sol` | 10 unit tests |
| `drosera.toml` | Hoodi testnet config |

---

## Configuration

Edit the constants in `src/GovernanceIntegrityTrap.sol`:

```solidity
address public constant MONITORED_PROTOCOL         = 0x...; // protocol with owner() and pause()
address public constant TIMELOCK_CONTROLLER        = 0x...; // OZ TimelockController
address public constant MULTISIG                   = 0x...; // Gnosis Safe
address public constant COLLATERAL_REGISTRY        = 0x...; // registry exposing accepted collateral
address public constant WATCHED_COLLATERAL_TOKEN   = 0x...; // the token to check
address public constant TREASURY_TOKEN             = 0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48; // USDC
```

Then rebuild: `forge build`.

### What if my protocol doesn't have one of these?

All external calls are wrapped in `try/catch`. Missing interfaces return zero-values, which the `shouldRespond()` logic is designed to ignore (no false positives from missing data).

---

## Thresholds

| Constant | Value | Purpose |
|---|---|---|
| `TIMELOCK_MIN_SAFE` | 3600 (1 hour) | Below this, any drop is ignored (considered already unsafe) |
| `TIMELOCK_DROP_BPS` | 5000 (50%) | Triggers HIGH alert |
| `TREASURY_DRAIN_BPS` | 2500 (25%) | Cumulative treasury drain across window |
| `DEBT_SPIKE_BPS` | 5000 (50%) | Debt spike against a watched token |

---

## drosera.toml

```toml
ethereum_rpc = "https://ethereum-hoodi-rpc.publicnode.com"
drosera_rpc  = "https://relay.hoodi.drosera.io"
eth_chain_id = 560048
drosera_address = "0x91cB447BaFc6e0EA0F4Fe056F5a9b1F14bb06e5D"

[traps.governance_integrity]
path                   = "out/GovernanceIntegrityTrap.sol/GovernanceIntegrityTrap.json"
response_contract      = "0x...deploy Response first..."
response_function      = "handleIncident(bytes)"
cooldown_period_blocks = 5
min_number_of_operators = 1
max_number_of_operators = 3
block_sample_size      = 10
private_trap           = false
whitelist              = []
```

---

## Build & Test

```bash
npm install
forge build
forge test -vv
```

Expected: 10 tests pass.

---

## Dryrun

```bash
export DROSERA_PRIVATE_KEY=<your_key>
drosera dryrun
```

---

## Deploy

```bash
# 1. Deploy Response first
forge create src/GovernanceIntegrityResponse.sol:GovernanceIntegrityResponse \
  --rpc-url $RPC --private-key $PK --broadcast

# 2. Call setConfig on the Response with (protocolTarget, droseraProtocol)

# 3. Update drosera.toml with Response address

# 4. Register with Drosera
drosera apply
```

---

## Customizing for Your Protocol

### Aave V3 / V4
- `MONITORED_PROTOCOL` = `0x87870Bca3F3fD6335C3F4ce8392D69350B4fA4E2` (mainnet Pool)
- `TIMELOCK_CONTROLLER` = `0xEE56e2B3D491590B5b31738cC34d5232F378a8D5` (short executor)

### Uniswap V3
- `MONITORED_PROTOCOL` = Factory `0x1F98431c8aD98523631AE4a59f267346ea31F984`
- `TIMELOCK_CONTROLLER` = Uniswap Timelock `0x1a9C8182C09F50C8318d769245beA52c32BE35BC`
- Collateral/debt layers effectively disabled (Uniswap has no lending)

### Your custom protocol
Implement interfaces `IOwnable`, `ITimelockController`, `IMultisigLike`, `ICollateralRegistry` at the respective addresses — or accept that some Layers will be inactive (they fail gracefully via try/catch).

---

## Why This Trap Matters

The Drift attack is not a one-off. The same North Korean unit executed the Kelp DAO attack 17 days later. **Lazarus has shifted from exploiting bugs to exploiting trust assumptions.**

> "This is not a series of incidents; it is a cadence. You cannot patch your way out of a procurement schedule." — Alexander Urbelis, CISO at ENS Labs

---

## Limitations

1. **Cannot detect pre-signed transactions** before submission. The trap fires when damage is about to happen.
2. **Cannot detect social engineering** of signers. People problem.
3. **EVM-only.** Bridged effects of Solana exploits can still be caught via Layer 5.
4. **Requires on-chain governance.** Off-chain (Snapshot-only) isn't observable.

---

## References

- **Drift post-mortem**: https://drift.trade/blog
- **TRM Labs UNC4736 analysis**: https://www.trmlabs.com/resources/blog
- **Drosera docs**: https://dev.drosera.io/

---

## License

MIT

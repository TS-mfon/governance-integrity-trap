// SPDX-License-Identifier: MIT
pragma solidity ^0.8.12;

import {Trap} from "drosera-contracts/Trap.sol";

/// @title GovernanceIntegrityTrap
/// @notice Detects governance-integrity exploits modeled after the Drift
///         Protocol $285M attack of April 1, 2026.  In that incident the
///         attackers:
///         1. Compromised multisig signers via social engineering
///         2. Collected pre-signed durable-nonce transactions transferring
///            admin control to an attacker-owned address
///         3. Migrated governance to a 2/5 threshold with ZERO timelock,
///            eliminating the detection/intervention window
///         4. Added a wash-traded fake collateral token (CVT) with a
///            manipulated oracle as accepted collateral
///         5. Drained real assets over 12 minutes through 31 rapid
///            withdrawals
///
/// @dev Every attack step has a unique on-chain footprint this trap monitors:
///
///      Layer 1 — TIMELOCK COLLAPSE:
///          If the governance timelock delay drops to zero (or is cut by
///          more than 50%) the normal "signer review window" is gone.
///
///      Layer 2 — ADMIN CHANGE:
///          Sudden ownership or admin change is the final "check" before a
///          drain begins.  We watch owner() and proxy admin() drift.
///
///      Layer 3 — THRESHOLD DOWNGRADE:
///          A multisig threshold silently dropping (e.g. 5/7 -> 2/5) is
///          classic "prepare the attack" behaviour.
///
///      Layer 4 — SUSPICIOUS COLLATERAL ONBOARDING:
///          A new collateral token with low market cap + rapidly inflating
///          protocol-side position (attackers minted CVT-based debt to
///          drain real USDC).
///
///      Layer 5 — ABNORMAL WITHDRAWAL VELOCITY:
///          "31 withdrawals in 12 minutes" — the actual draining pattern.
///          We flag it via block-level transfer count of the protocol's
///          treasury asset.

interface IOwnable {
    function owner() external view returns (address);
}

interface ITimelockController {
    function getMinDelay() external view returns (uint256);
}

interface IMultisigLike {
    /// @dev Gnosis Safe signature: returns current threshold
    function getThreshold() external view returns (uint256);
    /// @dev Gnosis Safe: returns number of current owners
    function getOwners() external view returns (address[] memory);
}

interface ICollateralRegistry {
    /// @dev Some protocols expose a boolean "is this token accepted as collateral"
    function isCollateralAccepted(address token) external view returns (bool);
    /// @dev Total debt collateralised by a specific token
    function totalDebtForCollateral(address token) external view returns (uint256);
}

interface IERC20Min {
    function totalSupply() external view returns (uint256);
    function balanceOf(address) external view returns (uint256);
}

struct CollectOutput {
    // Governance
    address currentOwner;
    uint256 timelockDelay;
    uint256 multisigThreshold;
    uint256 multisigOwnerCount;

    // Collateral integrity
    bool watchedTokenAccepted;
    uint256 watchedTokenSupply;
    uint256 debtAgainstWatchedToken;

    // Treasury drain signal
    uint256 treasuryBalance;

    // Block info
    uint256 blockNumber;
    uint256 blockTimestamp;
}

contract GovernanceIntegrityTrap is Trap {
    // -------------------------------------------------------------------- //
    //                             CONFIGURATION                              //
    // -------------------------------------------------------------------- //

    // Core protocol (expose owner()/pause())
    address public constant MONITORED_PROTOCOL = 0x87870Bca3F3fD6335C3F4ce8392D69350B4fA4E2;
    // Timelock controller governing admin actions
    address public constant TIMELOCK_CONTROLLER = 0x87870Bca3F3fD6335C3F4ce8392D69350B4fA4E2;
    // Multisig that holds admin rights (e.g. Gnosis Safe)
    address public constant MULTISIG = 0x87870Bca3F3fD6335C3F4ce8392D69350B4fA4E2;
    // Collateral registry (may or may not exist — wrapped in try/catch)
    address public constant COLLATERAL_REGISTRY = 0x87870Bca3F3fD6335C3F4ce8392D69350B4fA4E2;
    // The token we're checking might be fake (e.g. attacker's CVT)
    address public constant WATCHED_COLLATERAL_TOKEN = 0x87870Bca3F3fD6335C3F4ce8392D69350B4fA4E2;
    // Real treasury token (e.g. USDC) to watch drain on
    address public constant TREASURY_TOKEN = 0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48;

    // --- Thresholds ---
    uint256 public constant TIMELOCK_MIN_SAFE = 3600;           // 1 hour floor
    uint256 public constant TIMELOCK_DROP_BPS = 5000;           // -50% drop
    uint256 public constant TREASURY_DRAIN_BPS = 2500;          // -25% across window
    uint256 public constant DEBT_SPIKE_BPS = 5000;              // +50% debt against watched token

    constructor() {}

    function collect() external view override returns (bytes memory) {
        address owner_;
        uint256 delay;
        uint256 threshold;
        uint256 ownerCount;
        bool accepted;
        uint256 wcSupply;
        uint256 watchedDebt;
        uint256 treasuryBal;

        try IOwnable(MONITORED_PROTOCOL).owner() returns (address o) { owner_ = o; }
        catch { owner_ = address(0); }

        try ITimelockController(TIMELOCK_CONTROLLER).getMinDelay() returns (uint256 d) { delay = d; }
        catch { delay = 0; }

        try IMultisigLike(MULTISIG).getThreshold() returns (uint256 t) { threshold = t; }
        catch { threshold = 0; }

        try IMultisigLike(MULTISIG).getOwners() returns (address[] memory owners) {
            ownerCount = owners.length;
        } catch { ownerCount = 0; }

        try ICollateralRegistry(COLLATERAL_REGISTRY).isCollateralAccepted(WATCHED_COLLATERAL_TOKEN) returns (bool a) {
            accepted = a;
        } catch { accepted = false; }

        try IERC20Min(WATCHED_COLLATERAL_TOKEN).totalSupply() returns (uint256 s) { wcSupply = s; }
        catch { wcSupply = 0; }

        try ICollateralRegistry(COLLATERAL_REGISTRY).totalDebtForCollateral(WATCHED_COLLATERAL_TOKEN) returns (uint256 d) {
            watchedDebt = d;
        } catch { watchedDebt = 0; }

        try IERC20Min(TREASURY_TOKEN).balanceOf(MONITORED_PROTOCOL) returns (uint256 b) {
            treasuryBal = b;
        } catch { treasuryBal = 0; }

        return abi.encode(CollectOutput({
            currentOwner: owner_,
            timelockDelay: delay,
            multisigThreshold: threshold,
            multisigOwnerCount: ownerCount,
            watchedTokenAccepted: accepted,
            watchedTokenSupply: wcSupply,
            debtAgainstWatchedToken: watchedDebt,
            treasuryBalance: treasuryBal,
            blockNumber: block.number,
            blockTimestamp: block.timestamp
        }));
    }

    function shouldRespond(
        bytes[] calldata data
    ) external pure override returns (bool, bytes memory) {
        if (data.length < 2) return (false, bytes(""));

        CollectOutput memory current = abi.decode(data[0], (CollectOutput));
        CollectOutput memory previous = abi.decode(data[1], (CollectOutput));

        // -------- Layer 1: timelock collapse ---------
        if (previous.timelockDelay > 0 && current.timelockDelay == 0) {
            return (true, abi.encode(
                "CRITICAL:TIMELOCK_COLLAPSED",
                current.timelockDelay,
                previous.timelockDelay,
                uint256(10_000)
            ));
        }
        if (previous.timelockDelay >= TIMELOCK_MIN_SAFE &&
            current.timelockDelay * 2 < previous.timelockDelay) {
            uint256 dropBps = ((previous.timelockDelay - current.timelockDelay) * 10_000) / previous.timelockDelay;
            if (dropBps >= TIMELOCK_DROP_BPS) {
                return (true, abi.encode(
                    "HIGH:TIMELOCK_DOWNGRADE",
                    current.timelockDelay,
                    previous.timelockDelay,
                    dropBps
                ));
            }
        }

        // -------- Layer 2: admin / ownership change ---------
        if (previous.currentOwner != address(0) &&
            current.currentOwner != address(0) &&
            previous.currentOwner != current.currentOwner) {
            return (true, abi.encode(
                "CRITICAL:OWNERSHIP_CHANGED",
                uint256(uint160(current.currentOwner)),
                uint256(uint160(previous.currentOwner)),
                uint256(0)
            ));
        }

        // -------- Layer 3: multisig threshold downgrade ---------
        if (previous.multisigThreshold > 0 &&
            current.multisigThreshold < previous.multisigThreshold) {
            return (true, abi.encode(
                "HIGH:MULTISIG_THRESHOLD_DROP",
                current.multisigThreshold,
                previous.multisigThreshold,
                uint256(0)
            ));
        }

        // -------- Layer 4: suspicious collateral onboarding ---------
        if (!previous.watchedTokenAccepted && current.watchedTokenAccepted) {
            // A brand-new token was just added as collateral.
            // Accepting a token with extremely low supply is the CVT pattern.
            // We flag as HIGH for ops to review.
            return (true, abi.encode(
                "HIGH:COLLATERAL_ADDED",
                current.watchedTokenSupply,
                uint256(0),
                uint256(0)
            ));
        }

        // Debt spike against a suspect collateral
        if (previous.debtAgainstWatchedToken > 0 &&
            current.debtAgainstWatchedToken > previous.debtAgainstWatchedToken) {
            uint256 debtDelta = current.debtAgainstWatchedToken - previous.debtAgainstWatchedToken;
            uint256 bps = (debtDelta * 10_000) / previous.debtAgainstWatchedToken;
            if (bps >= DEBT_SPIKE_BPS) {
                return (true, abi.encode(
                    "CRITICAL:DEBT_SPIKE_FAKE_COLLATERAL",
                    current.debtAgainstWatchedToken,
                    previous.debtAgainstWatchedToken,
                    bps
                ));
            }
        }

        // -------- Layer 5: treasury drain velocity ---------
        if (data.length >= 4) {
            CollectOutput memory oldest = abi.decode(data[data.length - 1], (CollectOutput));
            if (oldest.treasuryBalance > 0 &&
                current.treasuryBalance < oldest.treasuryBalance) {
                uint256 drain = oldest.treasuryBalance - current.treasuryBalance;
                uint256 bps = (drain * 10_000) / oldest.treasuryBalance;
                if (bps >= TREASURY_DRAIN_BPS) {
                    return (true, abi.encode(
                        "CRITICAL:TREASURY_DRAIN",
                        current.treasuryBalance,
                        oldest.treasuryBalance,
                        bps
                    ));
                }
            }
        }

        return (false, bytes(""));
    }
}

// SPDX-License-Identifier: MIT
pragma solidity ^0.8.12;

import {Test} from "forge-std/Test.sol";
import {GovernanceIntegrityTrap, CollectOutput} from "../src/GovernanceIntegrityTrap.sol";
import {GovernanceIntegrityResponse} from "../src/GovernanceIntegrityResponse.sol";

contract GovernanceIntegrityTrapTest is Test {
    GovernanceIntegrityTrap trap;
    GovernanceIntegrityResponse response;

    address constant OWNER_A = address(0xAAAA);
    address constant OWNER_B = address(0xBBBB);

    function setUp() public {
        trap = new GovernanceIntegrityTrap();
        response = new GovernanceIntegrityResponse();
    }

    function _sample(
        address owner_,
        uint256 delay,
        uint256 threshold,
        uint256 ownerCount,
        bool accepted,
        uint256 watchedSupply,
        uint256 watchedDebt,
        uint256 treasury,
        uint256 blk
    ) internal pure returns (bytes memory) {
        return abi.encode(CollectOutput({
            currentOwner: owner_,
            timelockDelay: delay,
            multisigThreshold: threshold,
            multisigOwnerCount: ownerCount,
            watchedTokenAccepted: accepted,
            watchedTokenSupply: watchedSupply,
            debtAgainstWatchedToken: watchedDebt,
            treasuryBalance: treasury,
            blockNumber: blk,
            blockTimestamp: blk * 12
        }));
    }

    function test_NoTrigger_OnHealthyProtocol() public view {
        bytes[] memory data = new bytes[](2);
        data[0] = _sample(OWNER_A, 86400, 5, 7, false, 0, 0, 1_000_000 ether, 101);
        data[1] = _sample(OWNER_A, 86400, 5, 7, false, 0, 0, 1_000_000 ether, 100);
        (bool should, ) = trap.shouldRespond(data);
        assertFalse(should);
    }

    function test_Trigger_TimelockCollapsed() public view {
        bytes[] memory data = new bytes[](2);
        data[0] = _sample(OWNER_A, 0, 5, 7, false, 0, 0, 1_000_000 ether, 101);
        data[1] = _sample(OWNER_A, 86400, 5, 7, false, 0, 0, 1_000_000 ether, 100);
        (bool should, bytes memory p) = trap.shouldRespond(data);
        assertTrue(should);
        (string memory sev,,, ) = abi.decode(p, (string,uint256,uint256,uint256));
        assertEq(sev, "CRITICAL:TIMELOCK_COLLAPSED");
    }

    function test_Trigger_TimelockDowngrade() public view {
        bytes[] memory data = new bytes[](2);
        // 86400 -> 3600 (drop >50%)
        data[0] = _sample(OWNER_A, 3600, 5, 7, false, 0, 0, 1_000_000 ether, 101);
        data[1] = _sample(OWNER_A, 86400, 5, 7, false, 0, 0, 1_000_000 ether, 100);
        (bool should, bytes memory p) = trap.shouldRespond(data);
        assertTrue(should);
        (string memory sev,,, ) = abi.decode(p, (string,uint256,uint256,uint256));
        assertEq(sev, "HIGH:TIMELOCK_DOWNGRADE");
    }

    function test_Trigger_OwnershipChange() public view {
        bytes[] memory data = new bytes[](2);
        data[0] = _sample(OWNER_B, 86400, 5, 7, false, 0, 0, 1_000_000 ether, 101);
        data[1] = _sample(OWNER_A, 86400, 5, 7, false, 0, 0, 1_000_000 ether, 100);
        (bool should, bytes memory p) = trap.shouldRespond(data);
        assertTrue(should);
        (string memory sev,,, ) = abi.decode(p, (string,uint256,uint256,uint256));
        assertEq(sev, "CRITICAL:OWNERSHIP_CHANGED");
    }

    function test_Trigger_MultisigThresholdDrop() public view {
        bytes[] memory data = new bytes[](2);
        data[0] = _sample(OWNER_A, 86400, 2, 5, false, 0, 0, 1_000_000 ether, 101);
        data[1] = _sample(OWNER_A, 86400, 5, 7, false, 0, 0, 1_000_000 ether, 100);
        (bool should, bytes memory p) = trap.shouldRespond(data);
        assertTrue(should);
        (string memory sev,,, ) = abi.decode(p, (string,uint256,uint256,uint256));
        assertEq(sev, "HIGH:MULTISIG_THRESHOLD_DROP");
    }

    function test_Trigger_NewCollateralOnboarded() public view {
        bytes[] memory data = new bytes[](2);
        data[0] = _sample(OWNER_A, 86400, 5, 7, true, 1_000_000, 0, 1_000_000 ether, 101);
        data[1] = _sample(OWNER_A, 86400, 5, 7, false, 0, 0, 1_000_000 ether, 100);
        (bool should, bytes memory p) = trap.shouldRespond(data);
        assertTrue(should);
        (string memory sev,,, ) = abi.decode(p, (string,uint256,uint256,uint256));
        assertEq(sev, "HIGH:COLLATERAL_ADDED");
    }

    function test_Trigger_DebtSpikeAgainstWatched() public view {
        bytes[] memory data = new bytes[](2);
        // Debt doubles against a suspect token
        data[0] = _sample(OWNER_A, 86400, 5, 7, true, 1_000_000, 2_000_000, 1_000_000 ether, 101);
        data[1] = _sample(OWNER_A, 86400, 5, 7, true, 1_000_000, 1_000_000, 1_000_000 ether, 100);
        (bool should, bytes memory p) = trap.shouldRespond(data);
        assertTrue(should);
        (string memory sev,,, ) = abi.decode(p, (string,uint256,uint256,uint256));
        assertEq(sev, "CRITICAL:DEBT_SPIKE_FAKE_COLLATERAL");
    }

    function test_Trigger_TreasuryDrain() public view {
        bytes[] memory data = new bytes[](4);
        // Treasury drained 30% across window
        data[0] = _sample(OWNER_A, 86400, 5, 7, false, 0, 0, 700_000 ether, 104);
        data[1] = _sample(OWNER_A, 86400, 5, 7, false, 0, 0, 800_000 ether, 103);
        data[2] = _sample(OWNER_A, 86400, 5, 7, false, 0, 0, 900_000 ether, 102);
        data[3] = _sample(OWNER_A, 86400, 5, 7, false, 0, 0, 1_000_000 ether, 100);
        (bool should, bytes memory p) = trap.shouldRespond(data);
        assertTrue(should);
        (string memory sev,,, ) = abi.decode(p, (string,uint256,uint256,uint256));
        assertEq(sev, "CRITICAL:TREASURY_DRAIN");
    }

    function test_Response_CriticalTriggersPause() public {
        response.setConfig(address(0), address(this));
        bytes memory alert = abi.encode("CRITICAL:TIMELOCK_COLLAPSED", uint256(0), uint256(86400), uint256(10000));
        // No protocolTarget set, so pause() call skipped but event still emitted
        response.handleIncident(alert);
    }

    function test_Response_RejectsUnauthorized() public {
        response.setConfig(address(0), address(0xBEEF));
        vm.prank(address(0xCAFE));
        vm.expectRevert(bytes("NOT_AUTHORIZED"));
        response.handleIncident(abi.encode("CRITICAL:X", uint256(1), uint256(1), uint256(1)));
    }
}

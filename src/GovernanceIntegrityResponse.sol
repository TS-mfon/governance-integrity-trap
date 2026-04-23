// SPDX-License-Identifier: MIT
pragma solidity ^0.8.12;

/// @title GovernanceIntegrityResponse
/// @notice Response contract for GovernanceIntegrityTrap.
///         Emits categorized alerts and, for CRITICAL-severity incidents,
///         invokes `pause()` on the configured protocol target.
interface IPausableProtocol {
    function pause() external;
}

contract GovernanceIntegrityResponse {
    address public immutable owner;
    address public protocolTarget;
    address public droseraProtocol;

    event IncidentDetected(
        string severity,
        string category,
        uint256 observed,
        uint256 expected,
        uint256 bpsDelta,
        uint256 timestamp
    );
    event ProtocolPaused(address indexed target, string reason, uint256 timestamp);
    event ConfigUpdated(address protocolTarget, address droseraProtocol);

    modifier onlyOwner() {
        require(msg.sender == owner, "NOT_OWNER");
        _;
    }

    modifier onlyDroseraOrOwner() {
        require(msg.sender == droseraProtocol || msg.sender == owner, "NOT_AUTHORIZED");
        _;
    }

    constructor() {
        owner = msg.sender;
    }

    function setConfig(address _protocolTarget, address _droseraProtocol) external onlyOwner {
        protocolTarget = _protocolTarget;
        droseraProtocol = _droseraProtocol;
        emit ConfigUpdated(_protocolTarget, _droseraProtocol);
    }

    function handleIncident(bytes calldata alertData) external onlyDroseraOrOwner {
        (
            string memory severityTag,
            uint256 observed,
            uint256 expected,
            uint256 bpsDelta
        ) = abi.decode(alertData, (string, uint256, uint256, uint256));

        (string memory severity, string memory category) = _split(severityTag);

        emit IncidentDetected(severity, category, observed, expected, bpsDelta, block.timestamp);

        if (keccak256(bytes(severity)) == keccak256("CRITICAL") && protocolTarget != address(0)) {
            try IPausableProtocol(protocolTarget).pause() {
                emit ProtocolPaused(protocolTarget, category, block.timestamp);
            } catch {}
        }
    }

    function _split(string memory tag) private pure returns (string memory, string memory) {
        bytes memory b = bytes(tag);
        uint256 sepIdx = type(uint256).max;
        for (uint256 i = 0; i < b.length; i++) {
            if (b[i] == ":") { sepIdx = i; break; }
        }
        if (sepIdx == type(uint256).max) return (tag, "");
        bytes memory left = new bytes(sepIdx);
        for (uint256 i = 0; i < sepIdx; i++) left[i] = b[i];
        bytes memory right = new bytes(b.length - sepIdx - 1);
        for (uint256 i = 0; i < right.length; i++) right[i] = b[i + sepIdx + 1];
        return (string(left), string(right));
    }
}

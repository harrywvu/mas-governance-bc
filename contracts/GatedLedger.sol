// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import { ECDSA } from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import { MessageHashUtils } from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";

/// @title GatedLedger
/// @notice Wiring of the dual-gate pipeline into one contract. Both gates are
///         internal check functions; two owner-settable booleans
///         (gate1Enabled, gate2Enabled) select the mode:
///           none          both flags off  -> write without any checks
///           access-only   gate1 on        -> signature/phase/role/nonce checks
///           content-only  gate2 on        -> histogram drift check
///           dual          both flags on   -> access then content, then write
///         A single deployment covers all four modes, so measured gas
///         differences come purely from which checks ran.
///
/// @dev Math rules inherited from the standalone gates: no floats (histogram
///      bins and thresholds are integer basis points out of 10,000), distance
///      compared unaveraged against threshold * numBins, baseline updated
///      only on accept, never on a rejected write.
///
///      The bin count is set at deployment (dynamic uint16[] arrays), so the
///      experiment can sweep k without recompiling.
contract GatedLedger {
    enum Role { None, Monitor, Analyze, Admin, Report }
    enum Phase { Monitor, Analyze, Admin, Report }
    enum RejectReason {
        InvalidSignature,
        WrongPhase,
        UnauthorizedRole,
        NonceReused,
        Unauthorized,
        DriftExceeded
    }

    uint256 public immutable numBins;
    uint256 public constant WEIGHT = 1000;

    address public immutable owner;

    bool public gate1Enabled;
    bool public gate2Enabled;

    Phase public currentPhase;
    mapping(address => Role) public roles;
    mapping(Phase => mapping(Role => bool)) public authorizedRoles;
    mapping(address => mapping(uint256 => bool)) public usedNonces;

    mapping(Role => uint16[]) private _baselines;
    mapping(Role => uint16) public thresholds;

    /// @dev On-chain ledger of committed content hashes, per agent.
    mapping(address => bytes32[]) public ledger;

    function ledgerCount(address agent) external view returns (uint256) {
        return ledger[agent].length;
    }

    event GateFlagsSet(bool gate1Enabled, bool gate2Enabled);
    event RoleAssigned(address indexed agent, Role role);
    event RoleAuthorizationSet(Phase indexed phase, Role indexed role, bool authorized);
    event PhaseAdvanced(Phase newPhase);
    event ThresholdSet(Role indexed role, uint16 threshold);
    event BaselineInitialized(Role indexed role);
    event RequestRejected(
        address indexed agent,
        Phase indexed phase,
        uint256 nonce,
        bytes32 contentHash,
        RejectReason reason
    );
    event AttestationRejected(
        Role indexed role,
        address indexed agent,
        uint256 distance,
        uint256 allowance,
        RejectReason reason
    );
    event ContentCommitted(address indexed agent, Phase indexed phase, uint256 nonce, bytes32 contentHash);

    modifier onlyOwner() {
        require(msg.sender == owner, "GatedLedger: only owner");
        _;
    }

    constructor(address _owner, uint256 _numBins) {
        require(_numBins > 0, "GatedLedger: numBins must be > 0");
        owner = _owner;
        numBins = _numBins;
        for (uint256 i = uint256(Role.Monitor); i <= uint256(Role.Report); i++) {
            authorizedRoles[Phase(i - 1)][Role(i)] = true;
        }
    }

    // ---------------------------------------------------------------------
    // Owner configuration
    // ---------------------------------------------------------------------

    function setGateFlags(bool _gate1Enabled, bool _gate2Enabled) external onlyOwner {
        gate1Enabled = _gate1Enabled;
        gate2Enabled = _gate2Enabled;
        emit GateFlagsSet(_gate1Enabled, _gate2Enabled);
    }

    function assignRole(address agent, Role role) external onlyOwner {
        roles[agent] = role;
        emit RoleAssigned(agent, role);
    }

    function setRoleAuthorization(Phase phase, Role role, bool authorized) external onlyOwner {
        authorizedRoles[phase][role] = authorized;
        emit RoleAuthorizationSet(phase, role, authorized);
    }

    function advancePhase() external onlyOwner {
        require(currentPhase < Phase.Report, "GatedLedger: already in final phase");
        currentPhase = Phase(uint256(currentPhase) + 1);
        emit PhaseAdvanced(currentPhase);
    }

    function setThreshold(Role role, uint16 threshold) external onlyOwner {
        thresholds[role] = threshold;
        emit ThresholdSet(role, threshold);
    }

    function initBaseline(Role role, uint16[] calldata baseline) external onlyOwner {
        require(baseline.length == numBins, "GatedLedger: baseline length mismatch");
        _baselines[role] = baseline;
        emit BaselineInitialized(role);
    }

    function getBaseline(Role role) external view returns (uint16[] memory) {
        return _baselines[role];
    }

    // ---------------------------------------------------------------------
    // Pipeline
    // ---------------------------------------------------------------------

    /// @notice Attempts to commit a content hash to the ledger.
    ///         Runs Gate 1 (if enabled), then Gate 2 (if enabled); the hash is
    ///         written only if every enabled check passed.
    /// @param agent The agent whose role both gates evaluate. In dual and
    ///        access-only modes the signature must recover to this address.
    /// @param observed Gate 2 histogram, integer basis points.
    /// @return true if the write was committed, false otherwise.
    function commitWrite(
        address agent,
        Phase claimedPhase,
        uint256 nonce,
        bytes32 contentHash,
        bytes calldata signature,
        uint16[] calldata observed
    ) external returns (bool) {
        require(observed.length == numBins, "GatedLedger: observed length mismatch");
        if (gate1Enabled && !_checkGate1(agent, claimedPhase, nonce, contentHash, signature)) {
            return false;
        }
        if (gate2Enabled && !_checkGate2(agent, observed)) {
            return false;
        }

        if (gate1Enabled) {
            usedNonces[agent][nonce] = true;
        }
        ledger[agent].push(contentHash);
        emit ContentCommitted(agent, claimedPhase, nonce, contentHash);
        return true;
    }

    /// @notice Gate 1: signature validity -> phase match -> role authorized ->
    ///         nonce unused. Emits RequestRejected and returns false on the
    ///         first failing check.
    function _checkGate1(
        address agent,
        Phase claimedPhase,
        uint256 nonce,
        bytes32 contentHash,
        bytes calldata signature
    ) internal returns (bool) {
        bytes32 digest = MessageHashUtils.toEthSignedMessageHash(
            keccak256(abi.encode(agent, claimedPhase, nonce, contentHash))
        );

        (address recovered, ECDSA.RecoverError error, ) = ECDSA.tryRecover(digest, signature);
        if (error != ECDSA.RecoverError.NoError || recovered != agent) {
            emit RequestRejected(agent, claimedPhase, nonce, contentHash, RejectReason.InvalidSignature);
            return false;
        }

        if (claimedPhase != currentPhase) {
            emit RequestRejected(agent, claimedPhase, nonce, contentHash, RejectReason.WrongPhase);
            return false;
        }

        if (!authorizedRoles[claimedPhase][roles[agent]]) {
            emit RequestRejected(agent, claimedPhase, nonce, contentHash, RejectReason.UnauthorizedRole);
            return false;
        }

        if (usedNonces[agent][nonce]) {
            emit RequestRejected(agent, claimedPhase, nonce, contentHash, RejectReason.NonceReused);
            return false;
        }

        return true;
    }

    /// @notice Gate 2: histogram drift check for the agent's role. On accept,
    ///         updates that role's baseline (integer weighted average).
    function _checkGate2(address agent, uint16[] memory observed) internal returns (bool) {
        Role role = roles[agent];
        if (role == Role.None) {
            emit AttestationRejected(role, agent, 0, 0, RejectReason.Unauthorized);
            return false;
        }

        uint16[] memory baseline = _baselines[role];

        uint256 distance = 0;
        for (uint256 i = 0; i < numBins; i++) {
            uint256 diff = observed[i] > baseline[i]
                ? uint256(observed[i]) - uint256(baseline[i])
                : uint256(baseline[i]) - uint256(observed[i]);
            distance += diff;
        }

        uint256 allowance = uint256(thresholds[role]) * numBins;

        if (distance > allowance) {
            emit AttestationRejected(role, agent, distance, allowance, RejectReason.DriftExceeded);
            return false;
        }

        _updateBaseline(role, observed);
        return true;
    }

    function _updateBaseline(Role role, uint16[] memory observed) internal {
        uint16[] storage baseline = _baselines[role];
        for (uint256 i = 0; i < numBins; i++) {
            baseline[i] = uint16(
                (uint256(baseline[i]) * (WEIGHT - 1) + uint256(observed[i])) / WEIGHT
            );
        }
    }
}

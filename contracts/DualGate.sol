// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import { ECDSA } from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import { MessageHashUtils } from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";

/// @title DualGate
/// @notice Gated submission pipeline for the dual-gate research project.
///         Every request must carry a valid ECDSA signature from the claiming
///         agent; requests are accepted only if the claimed phase matches the
///         current phase, the agent's role is authorized for that phase, and
///         the nonce has not been used before.
/// @dev Failed checks do NOT revert: the transaction succeeds and an event is
///      emitted, leaving a persistent on-chain log of every rejected attempt.
contract DualGate {
    enum Role { None, Monitor, Analyze, Admin, Report }
    enum Phase { Monitor, Analyze, Admin, Report }
    enum RejectReason { InvalidSignature, WrongPhase, UnauthorizedRole, NonceReused }

    /// @dev Coordinator is the only address allowed to advance phases and
    ///      assign roles.
    address public immutable coordinator;

    Role public constant COORDINATOR_ROLE = Role.Admin;

    /// @dev The phase gates currently accepts submissions for.
    Phase public currentPhase;

    mapping(address => Role) public roles;
    mapping(Phase => mapping(Role => bool)) public authorizedRoles;
    mapping(address => mapping(uint256 => bool)) public usedNonces;

    event RoleAssigned(address indexed agent, Role role);
    event RoleAuthorizationSet(Phase indexed phase, Role indexed role, bool authorized);
    event PhaseAdvanced(Phase newPhase);
    event RequestAccepted(address indexed agent, Phase indexed phase, uint256 nonce, bytes32 contentHash);
    event RequestRejected(
        address indexed agent,
        Phase indexed phase,
        uint256 nonce,
        bytes32 contentHash,
        RejectReason reason
    );

    modifier onlyCoordinator() {
        require(msg.sender == coordinator, "DualGate: only coordinator");
        _;
    }

    constructor(address _coordinator) {
        coordinator = _coordinator;

        for (uint256 i = uint256(Role.Monitor); i <= uint256(Role.Report); i++) {
            authorizedRoles[Phase(i - 1)][Role(i)] = true;
        }
    }

    /// @notice Assigns (or revokes, with Role.None) an agent's role.
    function assignRole(address agent, Role role) external onlyCoordinator {
        roles[agent] = role;
        emit RoleAssigned(agent, role);
    }

    /// @notice Configures whether a role is authorized to submit during a phase.
    function setRoleAuthorization(Phase phase, Role role, bool authorized) external onlyCoordinator {
        authorizedRoles[phase][role] = authorized;
        emit RoleAuthorizationSet(phase, role, authorized);
    }

    /// @notice Advances to the next phase. Cannot advance past the last phase.
    function advancePhase() external onlyCoordinator {
        require(currentPhase < Phase.Report, "DualGate: already in final phase");
        currentPhase = Phase(uint256(currentPhase) + 1);
        emit PhaseAdvanced(currentPhase);
    }

    /// @notice The single submission gate. Checks, in order:
    ///         1. signature validity (recovered signer must equal `agent`)
    ///         2. claimed phase equals current phase
    ///         3. agent's role is authorized for that phase
    ///         4. nonce has not been used before
    /// @return true if the request passed all checks and was recorded; false
    ///         otherwise (a RequestRejected event is always emitted).
    function submitRequest(
        address agent,
        Phase claimedPhase,
        uint256 nonce,
        bytes32 contentHash,
        bytes calldata signature
    ) external returns (bool) {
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

        usedNonces[agent][nonce] = true;
        emit RequestAccepted(agent, claimedPhase, nonce, contentHash);
        return true;
    }
}

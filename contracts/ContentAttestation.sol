// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title ContentAttestation
/// @notice Gate 2 of the dual-gate pipeline: detects drift between an incoming
///         histogram and a per-role baseline histogram.
///
/// @dev No floating-point arithmetic anywhere. Histogram bins and thresholds
///      are integers in basis points (out of 10,000), so "50%" is stored as
///      5000. The distance between two histograms is a running integer sum of
///      absolute differences across bins; it is compared unaveraged against
///      threshold * NUM_BINS instead of dividing the sum by NUM_BINS first,
///      which would silently round the check.
///
///      The baseline is updated with an integer weighted moving average
///      (new = (old * (WEIGHT - 1) + observed) / WEIGHT) and ONLY from the
///      accepted path — a rejected attestation never touches the baseline.
contract ContentAttestation {
    /// @dev Mirrors DualGate's Role numbering so the two gates stay compatible
    ///      when composed later.
    enum Role { None, Monitor, Analyze, Admin, Report }
    enum RejectReason { Unauthorized, DriftExceeded }

    uint256 public constant NUM_BINS = 4;
    uint256 public constant WEIGHT = 1000;

    address public immutable owner;

    /// @dev Per-role baseline histogram, one uint16 per bin, basis points.
    mapping(Role => uint16[NUM_BINS]) private _baselines;

    /// @dev Per-role per-bin tolerance, basis points.
    mapping(Role => uint16) public thresholds;

    mapping(address => Role) public roles;

    event RoleAssigned(address indexed agent, Role role);
    event ThresholdSet(Role indexed role, uint16 threshold);
    event BaselineInitialized(Role indexed role);
    event AttestationAccepted(
        Role indexed role, address indexed submitter, uint256 distance, uint256 allowance
    );
    event AttestationRejected(
        Role indexed role,
        address indexed submitter,
        uint256 distance,
        uint256 allowance,
        RejectReason reason
    );

    modifier onlyOwner() {
        require(msg.sender == owner, "ContentAttestation: only owner");
        _;
    }

    constructor(address _owner) {
        owner = _owner;
    }

    function assignRole(address agent, Role role) external onlyOwner {
        roles[agent] = role;
        emit RoleAssigned(agent, role);
    }

    function setThreshold(Role role, uint16 threshold) external onlyOwner {
        thresholds[role] = threshold;
        emit ThresholdSet(role, threshold);
    }

    function initBaseline(Role role, uint16[NUM_BINS] calldata baseline) external onlyOwner {
        _baselines[role] = baseline;
        emit BaselineInitialized(role);
    }

    function getBaseline(Role role) external view returns (uint16[NUM_BINS] memory) {
        return _baselines[role];
    }

    /// @notice Submits an observed histogram for a role.
    /// @return true on full accept (distance within allowance; baseline then
    ///         updated), false on reject (nothing is written).
    function attest(Role role, uint16[NUM_BINS] calldata observed) external returns (bool) {
        if (roles[msg.sender] != role) {
            emit AttestationRejected(role, msg.sender, 0, uint256(thresholds[role]) * NUM_BINS, RejectReason.Unauthorized);
            return false;
        }

        uint16[NUM_BINS] memory baseline = _baselines[role];

        uint256 distance = 0;
        for (uint256 i = 0; i < NUM_BINS; i++) {
            uint256 diff = observed[i] > baseline[i]
                ? uint256(observed[i]) - uint256(baseline[i])
                : uint256(baseline[i]) - uint256(observed[i]);
            distance += diff;
        }

        // Unaverageed comparison: threshold is per-bin (basis points), so the
        // allowance over k bins is threshold * k. Never divide the distance.
        uint256 allowance = uint256(thresholds[role]) * NUM_BINS;

        if (distance > allowance) {
            emit AttestationRejected(role, msg.sender, distance, allowance, RejectReason.DriftExceeded);
            return false;
        }

        // Full accept: update the baseline with an integer weighted moving
        // average. Rejected writes never reach this path.
        _updateBaseline(role, observed);
        emit AttestationAccepted(role, msg.sender, distance, allowance);
        return true;
    }

    function _updateBaseline(Role role, uint16[NUM_BINS] memory observed) internal {
        uint16[NUM_BINS] storage baseline = _baselines[role];
        for (uint256 i = 0; i < NUM_BINS; i++) {
            baseline[i] = uint16(
                (uint256(baseline[i]) * (WEIGHT - 1) + uint256(observed[i])) / WEIGHT
            );
        }
    }
}

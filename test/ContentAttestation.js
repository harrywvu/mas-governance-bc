import { expect } from "chai";
import { network } from "hardhat";

const Role = { None: 0n, Monitor: 1n, Analyze: 2n, Admin: 3n, Report: 4n };
const RejectReason = { Unauthorized: 0n, DriftExceeded: 1n };

// All histograms are basis-point histograms: 4 bins, each bin out of 10,000,
// summing to exactly 10,000.
const BASELINE = [2500n, 2500n, 2500n, 2500n];
const THRESHOLD = 200n; // 2% per bin -> allowance = 200 * 4 = 800
const ALLOWANCE = 800n;

// Distance 600 <= 800: clearly within tolerance.
const NORMAL = [2800n, 2200n, 2500n, 2500n];
// Distance 3000 > 800: clearly drifted.
const DRIFTED = [4000n, 1000n, 2500n, 2500n];
// Distance exactly 800 == allowance: right at the threshold, must pass.
const AT_THRESHOLD = [2900n, 2100n, 2500n, 2500n];
// Distance 802 > 800: one basis point over the threshold, must fail.
const OVER_THRESHOLD = [2901n, 2099n, 2500n, 2500n];

describe("ContentAttestation", function () {
  let client;
  let owner, agent, outsider;
  let gate;

  before(async function () {
    client = await network.getOrCreate();
  });

  beforeEach(async function () {
    const signers = await client.ethers.getSigners();
    owner = signers[0];
    agent = signers[1];
    outsider = signers[2];

    const factory = await client.ethers.getContractFactory("ContentAttestation");
    gate = await factory.deploy(owner.address);
    await gate.waitForDeployment();

    await gate.connect(owner).assignRole(agent.address, Role.Monitor);
    await gate.connect(owner).setThreshold(Role.Monitor, THRESHOLD);
    await gate.connect(owner).initBaseline(Role.Monitor, BASELINE);
  });

  function distanceTo(observed) {
    return observed
      .map((v, i) => (v > BASELINE[i] ? v - BASELINE[i] : BASELINE[i] - v))
      .reduce((a, b) => a + b, 0n);
  }

  describe("baseline drift checks", function () {
    it("accepts a clearly-normal histogram (distance <= allowance)", async function () {
      const tx = await gate.connect(agent).attest(Role.Monitor, NORMAL);
      await expect(tx).to.emit(gate, "AttestationAccepted").withArgs(
        Role.Monitor, agent.address, distanceTo(NORMAL), ALLOWANCE
      );
    });

    it("rejects a clearly-drifted histogram and does not update the baseline", async function () {
      const before = await gate.getBaseline(Role.Monitor);
      const tx = await gate.connect(agent).attest(Role.Monitor, DRIFTED);
      await expect(tx).to.emit(gate, "AttestationRejected").withArgs(
        Role.Monitor, agent.address, distanceTo(DRIFTED), ALLOWANCE, RejectReason.DriftExceeded
      );
      const after = await gate.getBaseline(Role.Monitor);
      expect(after.map(String)).to.deep.equal(before.map(String));
    });

    it("passes a histogram exactly at the threshold (distance == allowance)", async function () {
      expect(distanceTo(AT_THRESHOLD)).to.equal(ALLOWANCE);
      const tx = await gate.connect(agent).attest(Role.Monitor, AT_THRESHOLD);
      await expect(tx).to.emit(gate, "AttestationAccepted").withArgs(
        Role.Monitor, agent.address, ALLOWANCE, ALLOWANCE
      );
    });

    it("rejects a histogram one basis point over the threshold", async function () {
      const tx = await gate.connect(agent).attest(Role.Monitor, OVER_THRESHOLD);
      await expect(tx).to.emit(gate, "AttestationRejected").withArgs(
        Role.Monitor, agent.address, distanceTo(OVER_THRESHOLD), ALLOWANCE, RejectReason.DriftExceeded
      );
    });
  });

  describe("baseline update path", function () {
    it("updates the baseline toward an accepted histogram (weighted average)", async function () {
      // Weighted average with WEIGHT=1000: bin1 = (2500*999 + 2200)/1000 = 2499
      await gate.connect(agent).attest(Role.Monitor, NORMAL);
      const updated = await gate.getBaseline(Role.Monitor);
      expect(updated[0]).to.equal(2500n); // (2500*999 + 2800)/1000 = 2500
      expect(updated[1]).to.equal(2499n); // (2500*999 + 2200)/1000 = 2499
      expect(updated[2]).to.equal(2500n);
      expect(updated[3]).to.equal(2500n);
    });

    it("never updates the baseline from a rejected write", async function () {
      await gate.connect(agent).attest(Role.Monitor, DRIFTED);
      const baseline = await gate.getBaseline(Role.Monitor);
      expect(baseline.map(String)).to.deep.equal(BASELINE.map(String));
    });
  });

  describe("access control", function () {
    it("rejects a caller without the claimed role", async function () {
      const tx = await gate.connect(outsider).attest(Role.Monitor, NORMAL);
      await expect(tx).to.emit(gate, "AttestationRejected").withArgs(
        Role.Monitor, outsider.address, 0n, ALLOWANCE, RejectReason.Unauthorized
      );
    });

    it("keeps baselines isolated per role", async function () {
      await gate.connect(agent).attest(Role.Monitor, NORMAL);
      await gate.connect(owner).initBaseline(Role.Analyze, BASELINE);
      const monitor = await gate.getBaseline(Role.Monitor);
      const analyze = await gate.getBaseline(Role.Analyze);
      expect(monitor.map(String)).to.not.deep.equal(analyze.map(String));
    });
  });
});

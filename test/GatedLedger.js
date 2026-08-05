import { expect } from "chai";
import { network } from "hardhat";

const Role = { None: 0n, Monitor: 1n, Analyze: 2n, Admin: 3n, Report: 4n };
const Phase = { Monitor: 0n, Analyze: 1n, Admin: 2n, Report: 3n };
const RejectReason = {
  InvalidSignature: 0n,
  WrongPhase: 1n,
  UnauthorizedRole: 2n,
  NonceReused: 3n,
  Unauthorized: 4n,
  DriftExceeded: 5n,
};

const HASH_A = "0x" + "aa".repeat(32);
const HASH_B = "0x" + "bb".repeat(32);

const BASELINE = [2500n, 2500n, 2500n, 2500n];
const THRESHOLD = 200n; // allowance = 800
const NORMAL = [2800n, 2200n, 2500n, 2500n]; // distance 600 -> accept
const DRIFTED = [4000n, 1000n, 2500n, 2500n]; // distance 3000 -> reject

describe("GatedLedger", function () {
  let client;
  let owner, agent, attacker;
  let gate;

  before(async function () {
    client = await network.getOrCreate();
  });

  beforeEach(async function () {
    const signers = await client.ethers.getSigners();
    owner = signers[0];
    agent = signers[1];
    attacker = signers[2];

    const factory = await client.ethers.getContractFactory("GatedLedger");
    gate = await factory.deploy(owner.address, 4n);
    await gate.waitForDeployment();

    await gate.connect(owner).assignRole(agent.address, Role.Monitor);
    await gate.connect(owner).setThreshold(Role.Monitor, THRESHOLD);
    await gate.connect(owner).initBaseline(Role.Monitor, BASELINE);
  });

  function computeDigest(agentAddress, phaseNum, nonce, contentHash) {
    const encoded = client.ethers.AbiCoder.defaultAbiCoder().encode(
      ["address", "uint8", "uint256", "bytes32"],
      [agentAddress, phaseNum, nonce, contentHash]
    );
    return client.ethers.keccak256(encoded);
  }

  async function signRequest(signer, agentAddress, phaseNum, nonce, contentHash) {
    const digest = computeDigest(agentAddress, phaseNum, nonce, contentHash);
    return signer.signMessage(client.ethers.getBytes(digest));
  }

  async function setFlags(g1, g2) {
    await gate.connect(owner).setGateFlags(g1, g2);
  }

  async function ledgerEntries(account) {
    const length = await gate.ledgerCount(account);
    const entries = [];
    for (let i = 0n; i < length; i++) {
      entries.push(await gate.ledger(account, i));
    }
    return entries;
  }

  describe("mode: none (both flags off)", function () {
    beforeEach(async function () {
      await setFlags(false, false);
    });

    it("commits the write with no signature and a drifted histogram", async function () {
      const tx = await gate.commitWrite(agent.address, Phase.Monitor, 1n, HASH_A, "0x", DRIFTED);
      await expect(tx).to.emit(gate, "ContentCommitted").withArgs(agent.address, Phase.Monitor, 1n, HASH_A);
      expect(await gate.ledgerCount(agent.address)).to.equal(1n);
      expect(await gate.ledger(agent.address, 0)).to.equal(HASH_A);
    });
  });

  describe("mode: access-only (gate1 on, gate2 off)", function () {
    beforeEach(async function () {
      await setFlags(true, false);
    });

    it("commits a valid signed request even with drifted content", async function () {
      const nonce = 1n;
      const signature = await signRequest(agent, agent.address, Phase.Monitor, nonce, HASH_A);
      const tx = await gate.commitWrite(agent.address, Phase.Monitor, nonce, HASH_A, signature, DRIFTED);
      await expect(tx).to.emit(gate, "ContentCommitted").withArgs(agent.address, Phase.Monitor, nonce, HASH_A);
    });

    it("rejects a forged signature", async function () {
      const nonce = 1n;
      const forged = await signRequest(attacker, agent.address, Phase.Monitor, nonce, HASH_A);
      const tx = await gate.commitWrite(agent.address, Phase.Monitor, nonce, HASH_A, forged, DRIFTED);
      await expect(tx).to.emit(gate, "RequestRejected").withArgs(
        agent.address, Phase.Monitor, nonce, HASH_A, RejectReason.InvalidSignature
      );
      expect(await gate.ledgerCount(agent.address)).to.equal(0n);
    });

    it("rejects a wrong claimed phase", async function () {
      const nonce = 1n;
      const signature = await signRequest(agent, agent.address, Phase.Analyze, nonce, HASH_A);
      const tx = await gate.commitWrite(agent.address, Phase.Analyze, nonce, HASH_A, signature, DRIFTED);
      await expect(tx).to.emit(gate, "RequestRejected").withArgs(
        agent.address, Phase.Analyze, nonce, HASH_A, RejectReason.WrongPhase
      );
    });

    it("rejects a replayed nonce", async function () {
      const nonce = 1n;
      const signature = await signRequest(agent, agent.address, Phase.Monitor, nonce, HASH_A);
      await gate.commitWrite(agent.address, Phase.Monitor, nonce, HASH_A, signature, DRIFTED);
      const replay = await signRequest(agent, agent.address, Phase.Monitor, nonce, HASH_B);
      const tx = await gate.commitWrite(agent.address, Phase.Monitor, nonce, HASH_B, replay, DRIFTED);
      await expect(tx).to.emit(gate, "RequestRejected").withArgs(
        agent.address, Phase.Monitor, nonce, HASH_B, RejectReason.NonceReused
      );
    });
  });

  describe("mode: content-only (gate1 off, gate2 on)", function () {
    beforeEach(async function () {
      await setFlags(false, true);
    });

    it("commits without a signature when content is within tolerance", async function () {
      const tx = await gate.commitWrite(agent.address, Phase.Monitor, 1n, HASH_A, "0x", NORMAL);
      await expect(tx).to.emit(gate, "ContentCommitted").withArgs(agent.address, Phase.Monitor, 1n, HASH_A);
    });

    it("rejects drifted content and does not commit", async function () {
      const tx = await gate.commitWrite(agent.address, Phase.Monitor, 1n, HASH_A, "0x", DRIFTED);
      await expect(tx).to.emit(gate, "AttestationRejected").withArgs(
        Role.Monitor, agent.address, 3000n, 800n, RejectReason.DriftExceeded
      );
      expect(await gate.ledgerCount(agent.address)).to.equal(0n);
    });

    it("does not track nonces (gate1 off)", async function () {
      await gate.commitWrite(agent.address, Phase.Monitor, 1n, HASH_A, "0x", NORMAL);
      const tx = await gate.commitWrite(agent.address, Phase.Monitor, 1n, HASH_B, "0x", NORMAL);
      await expect(tx).to.emit(gate, "ContentCommitted").withArgs(agent.address, Phase.Monitor, 1n, HASH_B);
    });
  });

  describe("mode: dual (both flags on)", function () {
    beforeEach(async function () {
      await setFlags(true, true);
    });

    it("commits a fully valid request", async function () {
      const nonce = 1n;
      const signature = await signRequest(agent, agent.address, Phase.Monitor, nonce, HASH_A);
      const tx = await gate.commitWrite(agent.address, Phase.Monitor, nonce, HASH_A, signature, NORMAL);
      await expect(tx).to.emit(gate, "ContentCommitted").withArgs(agent.address, Phase.Monitor, nonce, HASH_A);
      expect(await gate.usedNonces(agent.address, nonce)).to.equal(true);
      expect(await gate.ledgerCount(agent.address)).to.equal(1n);
      expect(await gate.ledger(agent.address, 0)).to.equal(HASH_A);
    });

    it("rejects a forged signature before any content check", async function () {
      const nonce = 1n;
      const forged = await signRequest(attacker, agent.address, Phase.Monitor, nonce, HASH_A);
      const tx = await gate.commitWrite(agent.address, Phase.Monitor, nonce, HASH_A, forged, NORMAL);
      await expect(tx).to.emit(gate, "RequestRejected").withArgs(
        agent.address, Phase.Monitor, nonce, HASH_A, RejectReason.InvalidSignature
      );
    });

    it("rejects drifted content even with a valid signature", async function () {
      const nonce = 1n;
      const signature = await signRequest(agent, agent.address, Phase.Monitor, nonce, HASH_A);
      const tx = await gate.commitWrite(agent.address, Phase.Monitor, nonce, HASH_A, signature, DRIFTED);
      await expect(tx).to.emit(gate, "AttestationRejected").withArgs(
        Role.Monitor, agent.address, 3000n, 800n, RejectReason.DriftExceeded
      );
    });

    it("does not burn the nonce when the content check rejects, so a corrected resubmit passes", async function () {
      const nonce = 1n;
      const signature = await signRequest(agent, agent.address, Phase.Monitor, nonce, HASH_A);
      await gate.commitWrite(agent.address, Phase.Monitor, nonce, HASH_A, signature, DRIFTED);

      const retry = await signRequest(agent, agent.address, Phase.Monitor, nonce, HASH_B);
      const tx = await gate.commitWrite(agent.address, Phase.Monitor, nonce, HASH_B, retry, NORMAL);
      await expect(tx).to.emit(gate, "ContentCommitted").withArgs(agent.address, Phase.Monitor, nonce, HASH_B);
    });

    it("updates the baseline only after a dual accept", async function () {
      const driftedSig = await signRequest(agent, agent.address, Phase.Monitor, 1n, HASH_A);
      await gate.commitWrite(agent.address, Phase.Monitor, 1n, HASH_A, driftedSig, DRIFTED); // gate2 rejects
      const before = await gate.getBaseline(Role.Monitor);

      const nonce = 2n;
      const signature = await signRequest(agent, agent.address, Phase.Monitor, nonce, HASH_A);
      await gate.commitWrite(agent.address, Phase.Monitor, nonce, HASH_A, signature, NORMAL);
      const after = await gate.getBaseline(Role.Monitor);

      expect(before.map(String)).to.deep.equal(BASELINE.map(String));
      expect(after.map(String)).to.deep.equal(["2500", "2499", "2500", "2500"]);
    });
  });

  describe("owner configuration", function () {
    it("cycles the turn clock through all phases and back to Monitor", async function () {
      for (const phase of [Phase.Analyze, Phase.Admin, Phase.Report, Phase.Monitor]) {
        const tx = await gate.connect(owner).advancePhase();
        await expect(tx).to.emit(gate, "PhaseAdvanced").withArgs(phase);
        expect(await gate.currentPhase()).to.equal(phase);
      }
    });

    it("reverts when a non-owner sets gate flags", async function () {
      await expect(gate.connect(attacker).setGateFlags(true, true)).to.be.revertedWith("GatedLedger: only owner");
    });

    it("defaults to both flags off", async function () {
      expect(await gate.gate1Enabled()).to.equal(false);
      expect(await gate.gate2Enabled()).to.equal(false);
    });
  });
});

import { expect } from "chai";
import { network } from "hardhat";

const Role = { None: 0n, Monitor: 1n, Analyze: 2n, Admin: 3n, Report: 4n };
const Phase = { Monitor: 0n, Analyze: 1n, Admin: 2n, Report: 3n };
const RejectReason = { InvalidSignature: 0n, WrongPhase: 1n, UnauthorizedRole: 2n, NonceReused: 3n };

const HASH_A = "0x" + "aa".repeat(32);
const HASH_B = "0x" + "bb".repeat(32);

describe("DualGate", function () {
  let client;
  let coordinator, agent, attacker, outsider;
  let gate;

  before(async function () {
    client = await network.getOrCreate();
  });

  beforeEach(async function () {
    const signers = await client.ethers.getSigners();
    coordinator = signers[0];
    agent = signers[1];
    attacker = signers[2];
    outsider = signers[3];

    const factory = await client.ethers.getContractFactory("DualGate");
    gate = await factory.deploy(coordinator.address);
    await gate.waitForDeployment();
  });

  function computeDigest(agentAddress, phaseNum, nonce, contentHash) {
    const encoded = client.ethers.AbiCoder.defaultAbiCoder().encode(
      ["address", "uint8", "uint256", "bytes32"],
      [agentAddress, phaseNum, nonce, contentHash]
    );
    return client.ethers.keccak256(encoded);
  }

  // Signs the request payload with the given signer. The 32-byte digest goes
  // through eth_sign, which applies the EIP-191 personal-message prefix —
  // matching MessageHashUtils.toEthSignedMessageHash on-chain.
  async function signRequest(signer, agentAddress, phaseNum, nonce, contentHash) {
    const digest = computeDigest(agentAddress, phaseNum, nonce, contentHash);
    return signer.signMessage(client.ethers.getBytes(digest));
  }

  describe("happy path", function () {
    it("accepts a valid request from an authorized agent", async function () {
      await gate.connect(coordinator).assignRole(agent.address, Role.Monitor);

      const nonce = 1n;
      const signature = await signRequest(agent, agent.address, Phase.Monitor, nonce, HASH_A);

      const tx = await gate.submitRequest(agent.address, Phase.Monitor, nonce, HASH_A, signature);
      await expect(tx).to.emit(gate, "RequestAccepted").withArgs(agent.address, Phase.Monitor, nonce, HASH_A);
      expect(await gate.usedNonces(agent.address, nonce)).to.equal(true);
    });
  });

  describe("attack taxonomy", function () {
    it("row 1 — rejects a forged signature (attacker signs claiming to be the agent)", async function () {
      await gate.connect(coordinator).assignRole(agent.address, Role.Monitor);

      const nonce = 1n;
      const forged = await signRequest(attacker, agent.address, Phase.Monitor, nonce, HASH_A);

      const tx = await gate.submitRequest(agent.address, Phase.Monitor, nonce, HASH_A, forged);
      await expect(tx)
        .to.emit(gate, "RequestRejected")
        .withArgs(agent.address, Phase.Monitor, nonce, HASH_A, RejectReason.InvalidSignature);
      expect(await gate.usedNonces(agent.address, nonce)).to.equal(false);
    });

    it("row 2 — rejects a request claiming the wrong phase", async function () {
      await gate.connect(coordinator).assignRole(agent.address, Role.Monitor);

      const nonce = 1n;
      const signature = await signRequest(agent, agent.address, Phase.Analyze, nonce, HASH_A);

      const tx = await gate.submitRequest(agent.address, Phase.Analyze, nonce, HASH_A, signature);
      await expect(tx)
        .to.emit(gate, "RequestRejected")
        .withArgs(agent.address, Phase.Analyze, nonce, HASH_A, RejectReason.WrongPhase);
      expect(await gate.usedNonces(agent.address, nonce)).to.equal(false);
    });

    it("row 3 — rejects a request from a role not authorized in the current phase", async function () {
      await gate.connect(coordinator).assignRole(agent.address, Role.Monitor);
      await gate.connect(coordinator).advancePhase(); // current phase is now Analyze

      const nonce = 1n;
      const signature = await signRequest(agent, agent.address, Phase.Analyze, nonce, HASH_A);

      const tx = await gate.submitRequest(agent.address, Phase.Analyze, nonce, HASH_A, signature);
      await expect(tx)
        .to.emit(gate, "RequestRejected")
        .withArgs(agent.address, Phase.Analyze, nonce, HASH_A, RejectReason.UnauthorizedRole);
      expect(await gate.usedNonces(agent.address, nonce)).to.equal(false);
    });

    it("row 4 — rejects a replayed nonce", async function () {
      await gate.connect(coordinator).assignRole(agent.address, Role.Monitor);

      const nonce = 1n;
      const signature = await signRequest(agent, agent.address, Phase.Monitor, nonce, HASH_A);
      await gate.submitRequest(agent.address, Phase.Monitor, nonce, HASH_A, signature);

      const replayed = await signRequest(agent, agent.address, Phase.Monitor, nonce, HASH_B);
      const tx = await gate.submitRequest(agent.address, Phase.Monitor, nonce, HASH_B, replayed);
      await expect(tx)
        .to.emit(gate, "RequestRejected")
        .withArgs(agent.address, Phase.Monitor, nonce, HASH_B, RejectReason.NonceReused);
      expect(await gate.usedNonces(agent.address, nonce)).to.equal(true);
    });
  });

  describe("phase advancement", function () {
    it("allows the coordinator to advance phases", async function () {
      expect(await gate.currentPhase()).to.equal(Phase.Monitor);
      await expect(gate.connect(coordinator).advancePhase()).to.emit(gate, "PhaseAdvanced").withArgs(Phase.Analyze);
      expect(await gate.currentPhase()).to.equal(Phase.Analyze);
    });

    it("reverts when a non-coordinator calls advancePhase", async function () {
      await expect(gate.connect(attacker).advancePhase()).to.be.revertedWith("DualGate: only coordinator");
    });
  });
});

import { network } from "hardhat";

const Role = { None: 0n, Monitor: 1n, Analyze: 2n, Admin: 3n, Report: 4n };
const Phase = { Monitor: 0n, Analyze: 1n, Admin: 2n, Report: 3n };

const HASH_A = "0x" + "aa".repeat(32);
const BASELINE = [2500n, 2500n, 2500n, 2500n];
const THRESHOLD = 200n;
const NORMAL = [2800n, 2200n, 2500n, 2500n];

const MODES = [
  { name: "none", gate1: false, gate2: false },
  { name: "access-only", gate1: true, gate2: false },
  { name: "content-only", gate1: false, gate2: true },
  { name: "dual", gate1: true, gate2: true },
];

async function main() {
  const client = await network.getOrCreate();
  const [owner, agent] = await client.ethers.getSigners();

  const factory = await client.ethers.getContractFactory("GatedLedger");
  const gate = await factory.deploy(owner.address, 4n);
  await gate.waitForDeployment();

  await gate.connect(owner).assignRole(agent.address, Role.Monitor);
  await gate.connect(owner).setThreshold(Role.Monitor, THRESHOLD);
  await gate.connect(owner).initBaseline(Role.Monitor, BASELINE);

  function computeDigest(agentAddress, phaseNum, nonce, contentHash) {
    const encoded = client.ethers.AbiCoder.defaultAbiCoder().encode(
      ["address", "uint8", "uint256", "bytes32"],
      [agentAddress, phaseNum, nonce, contentHash]
    );
    return client.ethers.keccak256(encoded);
  }

  console.log("mode         | g1    g2    | gas used (accepted commitWrite)");
  console.log("-------------|------------|--------------------------------");

  for (let i = 0; i < MODES.length; i++) {
    const { name, gate1, gate2 } = MODES[i];
    const nonce = BigInt(i + 1);

    await (await gate.connect(owner).setGateFlags(gate1, gate2)).wait();

    const digest = computeDigest(agent.address, Phase.Monitor, nonce, HASH_A);
    const signature = await agent.signMessage(client.ethers.getBytes(digest));

    const tx = await gate
      .connect(agent)
      .commitWrite(agent.address, Phase.Monitor, nonce, HASH_A, signature, NORMAL);
    const receipt = await tx.wait();

    console.log(
      `${name.padEnd(13)} | ${String(gate1).padEnd(4)} ${String(gate2).padEnd(4)} | ${receipt.gasUsed}`
    );
  }

  console.log("Deployed at:", await gate.getAddress());
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});

import { network } from "hardhat";

const OWNER_KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";

async function main() {
  const client = await network.getOrCreate();
  const owner = new client.ethers.Wallet(OWNER_KEY, client.ethers.provider);

  const factory = await client.ethers.getContractFactory("GatedLedger");
  const gate = await factory.deploy(owner.address, 4n);
  await gate.waitForDeployment();
  const address = await gate.getAddress();

  console.log(`GatedLedger deployed to: ${address}`);
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});

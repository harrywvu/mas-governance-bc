import { network } from "hardhat";

async function main() {
  const client = await network.connect();
  const [deployer] = await client.ethers.getSigners();
  const SimpleStorage = await client.ethers.getContractFactory("SimpleStorage", deployer);
  const simpleStorage = await SimpleStorage.deploy();
  await simpleStorage.waitForDeployment();
  const address = await simpleStorage.getAddress();
  console.log("SimpleStorage deployed to:", address);
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
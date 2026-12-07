const fs = require("fs");
const raw = JSON.parse(fs.readFileSync(process.env.W01_CONFIG_FIXTURE,"utf8"));
if (raw.error !== "" || raw.code !== "successful") throw new Error("response status");
const { NetworkConfig } = require(process.argv[2]);
const c = NetworkConfig.fromHttpResponse(raw.data.config);
const exactNumber = (value) => {
 const number = Number(value);
 if (!Number.isSafeInteger(number) || BigInt(number) !== value) throw new Error("fixture integer projection out of range");
 return number;
};
const projection = {
 chain_id:c.chainID, gas_per_data_byte:exactNumber(c.gasPerDataByte),min_gas_limit:exactNumber(c.minGasLimit),min_gas_price:exactNumber(c.minGasPrice),shards:c.numShards,round_duration:c.roundDuration,genesis_timestamp:c.genesisTimestamp,rounds_per_epoch:c.numRoundsPerEpoch,extra_gas_limit_guarded_tx:exactNumber(c.extraGasLimitForGuardedTransactions),gas_price_modifier:c.gasPriceModifier
};
fs.writeFileSync(process.env.W01_PROJECTION,JSON.stringify(projection)+"\n");

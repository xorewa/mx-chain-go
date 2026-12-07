mod network_config;
use network_config::NetworkConfigResponse;
use std::{env,fs};
fn main() {
 let raw=fs::read(env::var("W01_CONFIG_FIXTURE").unwrap()).unwrap();
 let response:NetworkConfigResponse=serde_json::from_slice(&raw).unwrap();
 assert_eq!(response.code,"successful"); assert_eq!(response.error,"");
 let c=response.data.unwrap().config;
 let projected=serde_json::json!({
  "chain_id":c.chain_id,"gas_per_data_byte":c.gas_per_data_byte,"min_gas_limit":c.min_gas_limit,
  "min_gas_price":c.min_gas_price,"shards":c.num_shards_without_meta,"round_duration":c.round_duration,"genesis_timestamp":c.start_time
 });
 fs::write(env::var("W01_PROJECTION").unwrap(),serde_json::to_string(&projected).unwrap()+"\n").unwrap();
}

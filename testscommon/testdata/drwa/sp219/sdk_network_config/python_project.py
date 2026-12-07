import json, os
from pathlib import Path
from multiversx_sdk.network_providers.http_resources import network_config_from_response
raw=json.loads(Path(os.environ["W01_CONFIG_FIXTURE"]).read_text())
assert raw["code"]=="successful" and raw["error"]==""
c=network_config_from_response(raw["data"]["config"])
projected = dict(chain_id=c.chain_id,gas_per_data_byte=c.gas_per_data_byte,min_gas_limit=c.min_gas_limit,min_gas_price=c.min_gas_price,shards=c.num_shards,round_duration=c.round_duration,genesis_timestamp=c.genesis_timestamp,rounds_per_epoch=c.num_rounds_per_epoch,extra_gas_limit_guarded_tx=c.extra_gas_limit_for_guarded_transactions,gas_price_modifier=c.gas_price_modifier)
Path(os.environ["W01_PROJECTION"]).write_text(json.dumps(projected)+"\n")

package data

import (
	"encoding/json"
	"os"
	"testing"
)

func TestNativeConfigFixture(t *testing.T) {
	raw, err := os.ReadFile(os.Getenv("W01_CONFIG_FIXTURE"))
	if err != nil {
		t.Fatal(err)
	}
	var v NetworkConfigResponse
	if err = json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if v.Code != "successful" || v.Error != "" || v.Data.Config == nil {
		t.Fatal("response status")
	}
	c := v.Data.Config
	projection := map[string]interface{}{
		"chain_id": c.ChainID, "gas_per_data_byte": c.GasPerDataByte, "min_gas_limit": c.MinGasLimit, "min_gas_price": c.MinGasPrice, "shards": c.NumShardsWithoutMeta, "round_duration": c.RoundDuration, "genesis_timestamp": c.StartTime,
		"rounds_per_epoch": c.RoundsPerEpoch, "extra_gas_limit_guarded_tx": c.ExtraGasLimitGuardedTx,
	}
	b, err := json.Marshal(projection)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(os.Getenv("W01_PROJECTION"), append(b, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
}

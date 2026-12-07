package configreader

import (
	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/config"
)

// LoadMainConfig reads the seednode's ordinary public main configuration.
// It is the seednode's existing native TOML reader, not the node startup
// configuration loader, and performs no network or service setup.
func LoadMainConfig(filepath string) (*config.Config, error) {
	cfg := &config.Config{}
	err := core.LoadTomlFile(cfg, filepath)
	if err != nil {
		return nil, err
	}

	return cfg, nil
}

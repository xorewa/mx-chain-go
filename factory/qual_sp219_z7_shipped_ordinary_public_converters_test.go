package factory_test

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/multiversx/mx-chain-go/common"
	commonFactory "github.com/multiversx/mx-chain-go/common/factory"
	"github.com/multiversx/mx-chain-go/factory"
	"github.com/stretchr/testify/require"
)

// Load the actual ordinary main file and exercise the same public converter
// and address decoding constructors used by the native factories.
func TestQualSP219Z7ShippedOrdinaryPublicConverters(t *testing.T) {
	cfg, err := common.LoadMainConfig("../cmd/node/config/config.toml")
	require.NoError(t, err)
	require.Equal(t, "bech32", cfg.AddressPubkeyConverter.Type)
	require.Equal(t, 32, cfg.AddressPubkeyConverter.Length)
	require.Equal(t, 64, cfg.AddressPubkeyConverter.SignatureLength)
	require.Equal(t, "erd", cfg.AddressPubkeyConverter.Hrp)
	require.Equal(t, "hex", cfg.ValidatorPubkeyConverter.Type)
	require.Equal(t, 96, cfg.ValidatorPubkeyConverter.Length)
	require.Equal(t, 48, cfg.ValidatorPubkeyConverter.SignatureLength)

	address, err := commonFactory.NewPubkeyConverter(cfg.AddressPubkeyConverter)
	require.NoError(t, err)
	require.Equal(t, 32, address.Len())
	validator, err := commonFactory.NewPubkeyConverter(cfg.ValidatorPubkeyConverter)
	require.NoError(t, err)
	require.Equal(t, 96, validator.Len())
	// Detached encoding input, not a private key or a network identity.
	raw := bytes.Repeat([]byte{0x42}, validator.Len())
	encoded, err := validator.Encode(raw)
	require.NoError(t, err)
	require.Equal(t, hex.EncodeToString(raw), encoded)
	decoded, err := validator.Decode(encoded)
	require.NoError(t, err)
	require.Equal(t, raw, decoded)

	for _, group := range []struct {
		name      string
		addresses []string
	}{
		{"crawler", cfg.BuiltInFunctions.AutomaticCrawlerAddresses},
		{"dns", cfg.BuiltInFunctions.DNSV2Addresses},
	} {
		t.Run(group.name, func(t *testing.T) {
			require.NotEmpty(t, group.addresses)
			decoded, err := factory.DecodeAddresses(address, group.addresses)
			require.NoError(t, err)
			require.Len(t, decoded, len(group.addresses))
			for i, value := range decoded {
				require.Len(t, value, address.Len())
				encoded, err := address.Encode(value)
				require.NoError(t, err)
				require.True(t, group.addresses[i] == encoded, "configured public address %d round trip", i)
			}
		})
	}
}

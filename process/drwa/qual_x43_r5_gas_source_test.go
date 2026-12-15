package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// SYNTHETIC — localnet only; does not satisfy any authentic-source requirement (entry 296).
type x43RootStartQuote struct{ quote RootStartFundingQuote }

func (s *x43RootStartQuote) IsInterfaceNil() bool { return s == nil }
func (s *x43RootStartQuote) RootStartFundingQuote(RootSelectedRecord) (RootStartFundingQuote, error) {
	return s.quote, nil
}
func x43SyntheticRootEscrowAddress() []byte {
	address := bytes.Clone(core.ESDTSCAddress)
	address[29] = 0x43
	return address
}

func TestC8AssetEscrowRouteCannotInstall(t *testing.T) {
	meta := newSP222Node(t, core.MetachainShardId, true)
	selected, _ := x54TestOnlyRootSelection(t)
	writer, _ := x54RootWriter(t, meta.store, selected)
	quote := &x43RootStartQuote{quote: RootStartFundingQuote{StartGas: 100, RetainedGas: 1000,
		PriceIdentity: bytes.Repeat([]byte{0x19}, 32), EscrowAddress: x43SyntheticRootEscrowAddress()}}
	owner, err := NewRootStartFundingOwner(writer, quote, RootStartFundingLimits{Reservations: 1, RetainedBytes: 4096})
	require.ErrorIs(t, err, ErrCarrierFunding)
	require.Nil(t, owner)
	require.ErrorIs(t, InstallRootStartFundingOwner(&MetaClassification{}, new(RootStartFundingOwner)),
		ErrCarrierFunding, "R4 asset escrow cannot be an installed source-gas-unit reservation")
}

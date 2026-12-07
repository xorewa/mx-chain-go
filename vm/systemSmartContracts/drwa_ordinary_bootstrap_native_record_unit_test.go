package systemSmartContracts

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
)

// Exercise the shared local record predicate on native ordinary creator
// records only, with the ordinary cleanup flag off. No regulated manager,
// registration, cancellation, normalization, fan-out admission or ACK is
// created. This is readback of the ordinary creator's own pending record.
func TestOrdinaryNativeBootstrapInertRecordReadback(t *testing.T) {
	families := []string{core.FungibleESDT, core.NonFungibleESDTv2, core.SemiFungibleESDT, core.MetaESDT,
		core.DynamicNFTESDT, core.DynamicSFTESDT, core.DynamicMetaESDT}
	for _, family := range families {
		t.Run(family, func(t *testing.T) {
			e, _, _, _, _, _ := qualNativeRegistration(t)
			flags := e.enableEpochsHandler.(*enableEpochsHandlerMock.EnableEpochsHandlerStub)
			flags.RemoveActiveFlags(common.ESDTMetadataContinuousCleanupFlag)
			owner := bytes.Repeat([]byte{1}, 32)
			id, created, err := e.createNewToken(owner, []byte("OrdinaryToken"), []byte("ORDIN"),
				new(big.Int), 0, nil, []byte(family))
			require.NoError(t, err)
			require.True(t, drwaBootstrapNativeRecordInert(created, owner, []byte(family)))
			record, err := e.getExistingToken(id)
			require.NoError(t, err)
			require.Equal(t, owner, record.OwnerAddress)
			require.Equal(t, []byte(family), record.TokenType)
			require.Equal(t, new(big.Int), record.MintedValue)
			require.Equal(t, new(big.Int), record.BurntValue)
			require.Empty(t, record.SpecialRoles)
			require.False(t, record.IsPaused)
			require.False(t, record.NFTCreateStopped)
			require.Zero(t, record.NumWiped)
			require.True(t, drwaBootstrapNativeRecordInert(record, owner, []byte(family)))
		})
	}
}

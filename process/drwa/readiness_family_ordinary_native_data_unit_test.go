package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm/systemSmartContracts"
)

// Read the genuine native decoder over persisted ordinary token data for all
// seven families. No readiness, authority, ACK, effect or funding record is
// installed. Only the family readback projection is executed.
func TestOrdinaryNativeReadinessFamilyData(t *testing.T) {
	families := []string{core.FungibleESDT, core.NonFungibleESDTv2, core.SemiFungibleESDT, core.MetaESDT,
		core.DynamicNFTESDT, core.DynamicSFTESDT, core.DynamicMetaESDT}
	marshaller := &marshal.GogoProtoMarshalizer{}
	for _, family := range families {
		t.Run(family, func(t *testing.T) {
			store := qualContainmentStore(t)
			token := []byte("SAMPLE-abcdef")
			ordinary := &systemSmartContracts.ESDTDataV2{OwnerAddress: bytes.Repeat([]byte{1}, 32),
				TokenName: []byte("Ordinary"), TickerName: []byte("SAMPLE"), TokenType: []byte(family)}
			raw, err := marshaller.Marshal(ordinary)
			require.NoError(t, err)
			account, err := store.LoadAccount(core.ESDTSCAddress)
			require.NoError(t, err)
			require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue(token, raw))
			require.NoError(t, store.SaveAccount(account))
			store = qualSP224Reopen(t, store)
			reader, err := systemSmartContracts.NewDRWABurnRoleReader(store, marshaller)
			require.NoError(t, err)
			owner := &BurnForAllReadiness{args: ArgsBurnForAllReadiness{Roles: reader, Families: reader}}
			root, journal := qualSP224State(t, store)
			require.NoError(t, owner.verifyNativeFamily(token, []byte(family)))
			observed, err := reader.TokenFamily(token)
			require.NoError(t, err)
			require.Equal(t, []byte(family), observed)
			afterRoot, afterJournal := qualSP224State(t, store)
			require.Equal(t, root, afterRoot)
			require.Equal(t, journal, afterJournal)
		})
	}
}

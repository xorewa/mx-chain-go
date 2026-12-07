package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/multiversx/mx-chain-go/vm/systemSmartContracts"
)

// The same native reader used by activation and seal reports the actual
// persisted ordinary asset's admin data. No reserved manager, regulated
// registration, CEB admission, seal, or expected commitment is installed.
func TestOrdinaryNativeBootstrapAdminData(t *testing.T) {
	store := qualContainmentStore(t)
	marshaller := &marshal.GogoProtoMarshalizer{}
	token := []byte("SAMPLE-abcdef")
	owner := bytes.Repeat([]byte{1}, 32)
	holder := bytes.Repeat([]byte{2}, 32)
	role := []byte(core.ESDTRoleLocalMint)
	ordinary := &systemSmartContracts.ESDTDataV2{
		OwnerAddress: owner, TokenName: []byte("Ordinary"), TickerName: []byte("SAMPLE"),
		TokenType: []byte(core.FungibleESDT), Mintable: true, CanPause: true, CanChangeOwner: true,
		CanAddSpecialRoles: true,
		SpecialRoles:       []*systemSmartContracts.ESDTRoles{{Address: holder, Roles: [][]byte{role}}},
	}
	raw, err := marshaller.Marshal(ordinary)
	require.NoError(t, err)
	account, err := store.LoadAccount(core.ESDTSCAddress)
	require.NoError(t, err)
	require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue(token, raw))
	require.NoError(t, store.SaveAccount(account))
	store = qualSP224Reopen(t, store)
	root, journal := qualSP224State(t, store)
	reader, err := systemSmartContracts.NewDRWABurnRoleReader(store, marshaller)
	require.NoError(t, err)
	want := vm.DRWATokenAdminRecord{
		Owner: owner, TokenType: []byte(core.FungibleESDT), Mintable: true, CanPause: true,
		CanChangeOwner: true, CanAddSpecialRoles: true,
		Roles: []vm.DRWATokenRoleHolder{{Address: holder, Roles: [][]byte{role}}},
	}
	input := bytes.Clone(token)
	data, err := readNativeTokenAdminData(reader, input)
	require.NoError(t, err)
	require.Equal(t, token, data.token)
	require.Equal(t, want, data.record)
	require.Equal(t, []byte{1, 0, 1, 0, 0, 0, 1, 0, 1, 0, 0, 0}, tokenAdminFlags(data.record))

	// The identity and all record slices are detached from the caller and
	// the underlying native record. A second observation is identical.
	input[0], data.record.Owner[0], data.record.TokenType[0] = 'x', 'x', 'x'
	data.record.Roles[0].Address[0], data.record.Roles[0].Roles[0][0] = 'x', 'x'
	require.Equal(t, token, data.token)
	data.token[0] = 'x'
	again, err := readNativeTokenAdminData(reader, token)
	require.NoError(t, err)
	require.Equal(t, token, again.token)
	require.Equal(t, want, again.record)
	// An ordinary FT's persisted family is not an SFT family.
	readiness := &BurnForAllReadiness{args: ArgsBurnForAllReadiness{Families: reader}}
	require.ErrorIs(t, readiness.verifyNativeFamily(token, []byte(core.SemiFungibleESDT)), ErrBurnForAllNotReady)
	afterRoot, afterJournal := qualSP224State(t, store)
	require.Equal(t, root, afterRoot)
	require.Equal(t, journal, afterJournal)
}

// An ordinary token that has not been issued has no native admin observation.
// The read-only helper returns no detached data and does not create a record.
func TestOrdinaryNativeBootstrapAdminDataMissingToken(t *testing.T) {
	store := qualContainmentStore(t)
	marshaller := &marshal.GogoProtoMarshalizer{}
	reader, err := systemSmartContracts.NewDRWABurnRoleReader(store, marshaller)
	require.NoError(t, err)
	token := []byte("SAMPLE-abcdef")
	root, journal := qualSP224State(t, store)
	observed, err := readNativeTokenAdminData(reader, token)
	require.Error(t, err)
	require.Empty(t, observed.token)
	require.Equal(t, vm.DRWATokenAdminRecord{}, observed.record)
	readiness := &BurnForAllReadiness{args: ArgsBurnForAllReadiness{Families: reader}}
	require.Error(t, readiness.verifyNativeFamily(token, []byte(core.FungibleESDT)))
	require.Equal(t, []byte("SAMPLE-abcdef"), token)
	afterRoot, afterJournal := qualSP224State(t, store)
	require.Equal(t, root, afterRoot)
	require.Equal(t, journal, afterJournal)
}

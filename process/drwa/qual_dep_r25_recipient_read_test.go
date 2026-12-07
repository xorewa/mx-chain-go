package drwa

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// No native source evidence is installed. The original recipient boundary
// must refuse without calling either result owner or mutating the store.
func TestDepR25RecipientUnavailableOriginalRollsBack(t *testing.T) {
	store := qualRegistrationStore(t, 0)
	owner := &NativeDirectHolderOwner{args: ArgsNativeDirectHolderOwner{
		Setup:  &SetupShard{args: ArgsSetupShard{Accounts: store}},
		Holder: &HolderDecisionAdmission{},
	}}
	root, journal := qualSP224State(t, store)
	output, err := owner.ExecuteDestinationSettlement(nil, nil, nil, 1,
		func(*vmcommon.VMOutput, uint64) (*smartContractResult.SmartContractResult, error) {
			t.Fatal("missing original reached result owner")
			return nil, nil
		},
		func(*vmcommon.VMOutput, *smartContractResult.SmartContractResult, uint64, uint32) error {
			t.Fatal("missing original reached publication")
			return nil
		})
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.Nil(t, output)
	after, afterJournal := qualSP224State(t, store)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
}

// Read-only recipient binding in the existing committed CEB fixture.
// The position reader provides data only; no source effect or native
// settlement policy is attached to this specimen.
func TestDepR25RecipientCurrentBinding(t *testing.T) {
	qualF2NativeHolderCurrentControlRetainedSetup(t, false,
		func(a *HolderDecisionAdmission, header *HeaderTimeContext, _ *currentLocalView, want HolderAppliedPlaneBinding) {
			store := a.args.Accounts
			setup := a.args.Setup.(*SetupShard)
			snapshot := store.JournalLen()
			destination := bytes.Repeat([]byte{0x77}, 32)
			account, err := store.LoadAccount(destination)
			require.NoError(t, err)
			require.NoError(t, store.SaveAccount(account))
			defer func() { require.NoError(t, store.RevertToSnapshot(snapshot)) }()
			root, journal := qualSP224State(t, store)
			in := a.inputs()
			plane := &dep2PlaneReadbackSupplier{t: t, header: header, want: want.clone()}
			detached := &HolderDecisionAdmission{args: a.args, codec: a.codec, source: in.source, finality: in.finality, nativeCurrent: in.nativeCurrent, plane: plane}
			context, err := NewNativeDirectPositionContext(setup, detached)
			require.NoError(t, err)
			bounds := &dep2ReadOnlyPositionBounds{t: t, header: header, want: want.clone(), version: core.NotSpecified}
			context.bounds = bounds
			owner := &NativeDirectHolderOwner{args: ArgsNativeDirectHolderOwner{Setup: setup, Holder: a, Current: context}}
			selected := nativeValueOriginal{header: header, token: want.Token, destination: destination}
			boundary := &RollbackContainment{stores: []state.AccountsAdapter{store}, nativeOwned: true}
			reader := &currentLifecycleReader{boundary: boundary, current: setup.args.Dependencies.current}
			require.NoError(t, boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
				got, e := owner.recipientCurrentBinding(op, reader, selected)
				require.NoError(t, e)
				require.Equal(t, want.CEBEpoch, got.epoch)
				require.Equal(t, want.CEBHash, got.hash)
				require.Equal(t, want.DependencyHash, got.dependencies)
				require.Equal(t, want.Token, got.position.token)
				require.Equal(t, 3, got.position.maxLegs)
				require.Equal(t, 7, got.position.maxKeys)
				require.NotSame(t, &bounds.version, got.position.leafVersion)
				got.hash[0] ^= 1
				got.dependencies[0] ^= 1
				again, e := owner.recipientCurrentBinding(op, reader, selected)
				require.NoError(t, e)
				require.Equal(t, want.CEBHash, again.hash)
				require.Equal(t, want.DependencyHash, again.dependencies)
				return nil, nil
			}))
			after, afterJournal := qualSP224State(t, store)
			require.Equal(t, root, after)
			require.Equal(t, journal, afterJournal)
			// An absent local token cannot select even a detached position view.
			bad := selected
			bad.token = []byte("ABSENT-abcdef")
			boundary = &RollbackContainment{stores: []state.AccountsAdapter{store}, nativeOwned: true}
			reader.boundary = boundary
			require.Error(t, boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
				_, e := owner.recipientCurrentBinding(op, reader, bad)
				return nil, e
			}))
			// A missing local destination or unavailable independent position
			// resource must likewise refuse the complete current binding.
			bad = selected
			bad.destination = nil
			boundary = &RollbackContainment{stores: []state.AccountsAdapter{store}, nativeOwned: true}
			reader.boundary = boundary
			require.ErrorIs(t, boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
				_, e := owner.recipientCurrentBinding(op, reader, bad)
				return nil, e
			}), errDirectHolderRoute)
			bounds.err = errCurrentLocalDependency
			boundary = &RollbackContainment{stores: []state.AccountsAdapter{store}, nativeOwned: true}
			reader.boundary = boundary
			require.ErrorIs(t, boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
				_, e := owner.recipientCurrentBinding(op, reader, selected)
				return nil, e
			}), errDirectHolderRoute)
			after, afterJournal = qualSP224State(t, store)
			require.Equal(t, root, after)
			require.Equal(t, journal, afterJournal)
		})
}

// The ordinary parsed transfer alone supplies no restriction policy. Check
// both refusal of mismatched legs and refusal of an otherwise matching leg
// when the independent policy is unavailable.
func TestDepR25RecipientGateRefusesWithoutRestrictions(t *testing.T) {
	store := qualRegistrationStore(t, 0)
	token, sender, destination := []byte("ORDINARY-abcdef"), bytes.Repeat([]byte{3}, 32), bytes.Repeat([]byte{4}, 32)
	g := &nativeRecipientSettlementGate{
		selected: nativeValueOriginal{token: token, destination: destination},
		effect: &recipientSourceEffectBinding{identity: valueEffectIdentity{token: token}, destination: destination,
			roles: nativeValidation.NativeOriginalSourceFacts{Sender: sender}, record: &directFTSourceRecord{quantity: big.NewInt(5)}},
		reader: &currentLifecycleReader{boundary: &RollbackContainment{stores: []state.AccountsAdapter{store}}},
		policy: &NativeHolderPolicy{},
	}
	root, journal := qualSP224State(t, store)
	parsed := &vmcommon.ParsedESDTTransfers{RcvAddr: destination, ESDTTransfers: []*vmcommon.ESDTTransfer{{ESDTTokenName: token, ESDTTokenType: uint32(core.Fungible), ESDTValue: big.NewInt(5)}}}
	require.ErrorIs(t, g.CheckTransfer(core.BuiltInFunctionESDTTransfer, sender, parsed, nil), errDirectHolderRoute)
	parsed.ESDTTransfers[0].ESDTValue = big.NewInt(6)
	require.ErrorIs(t, g.CheckTransfer(core.BuiltInFunctionESDTTransfer, sender, parsed, nil), errDirectHolderRoute)
	require.ErrorIs(t, g.verifyOwnedRestrictions(), errDirectHolderRoute)
	after, afterJournal := qualSP224State(t, store)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
}

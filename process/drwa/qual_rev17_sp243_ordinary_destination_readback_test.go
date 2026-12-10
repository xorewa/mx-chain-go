package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/stretchr/testify/require"
)

// Read only ordinary native accounts and the absent local decision slots.
// No holder writer, finality owner, policy evidence or destination credit is
// installed. Reopening must not create a decision or consult the source wallet.
func TestQualRev17SP243OrdinaryDestinationReadback(t *testing.T) {
	f := routeOperationTransferFixture(t, core.BuiltInFunctionESDTTransfer, "receiver")
	token := []byte("ORDINARY-abcdef")
	original, err := f.store.RootHash()
	require.NoError(t, err)
	for _, stage := range []string{"initial", "reopened"} {
		t.Run(stage, func(t *testing.T) {
			if stage == "reopened" {
				f.store = qualSP224Reopen(t, f.store)
				f.args.Accounts = f.store
			}
			root, journal := qualSP224State(t, f.store)
			require.Equal(t, original, root)
			// Construct the real local readers without attaching any
			// decision authority or installing protected state.
			hasher := blake2b.NewBlake2b()
			gate, err := NewLocalDependencyGate(ArgsLocalDependencyGate{
				Accounts: f.store, Marshaller: f.args.Marshalizer, Hasher: hasher, RecordBytes: 4096,
			})
			require.NoError(t, err)
			effects, err := NewOpenEffects(ArgsOpenEffects{
				Accounts: f.store, Marshaller: f.args.Marshalizer, Hasher: hasher, RecordBytes: 4096,
			})
			require.NoError(t, err)
			setup, err := NewSetupShard(ArgsSetupShard{
				Accounts: f.store, Marshaller: f.args.Marshalizer, Hasher: hasher,
				Coordinator: f.args.ShardCoordinator, RecordBytes: 4096, AmountBytes: 32,
				Dependencies: gate, Effects: effects,
			})
			require.NoError(t, err)
			admission, err := NewHolderDecisionAdmission(ArgsHolderDecisionAdmission{
				Accounts: f.store, Marshaller: f.args.Marshalizer, Hasher: hasher,
				Coordinator: f.args.ShardCoordinator, RecordBytes: 4096, Dependencies: gate, Setup: setup,
			})
			require.NoError(t, err)
			require.Nil(t, admission.NativeHolderPolicy())
			require.NoError(t, admission.VerifyLocalHolderEOA(f.destination))
			for _, class := range []HolderDecisionClass{HolderEligibilityDecision, HolderFinancialCrimeDecision} {
				raw, hash, err := admission.ReadLocalFinalHolderHead(class, token, f.destination)
				require.NoError(t, err)
				require.Empty(t, raw)
				require.Empty(t, hash)
				// A remote source is not a local recipient's head.
				raw, hash, err = admission.ReadLocalFinalHolderHead(class, token, f.source)
				require.ErrorIs(t, err, ErrHolderDecisionAdmission)
				require.Empty(t, raw)
				require.Empty(t, hash)
			}
			var factors destinationHolderFactSource = &nativeHolderFinalFactors{admission: admission}
			require.False(t, factors.IsInterfaceNil())
			marked, epoch, eligibility, crime, err := factors.CurrentDestinationHolderFactors(token, f.destination, 1)
			require.ErrorIs(t, err, ErrHolderDecisionAdmission)
			require.False(t, marked)
			require.Zero(t, epoch)
			require.Nil(t, eligibility)
			require.Nil(t, crime)

			native := f.operation(t)
			sender, receiver, err := resolveDirectFTRecipientAccounts(native.accounts, f.input)
			require.NoError(t, err)
			require.Nil(t, sender)
			require.Equal(t, f.destination, receiver.AddressBytes())
			require.NoError(t, native.guard.finish())
			require.EqualValues(t, 100, f.balance(t, f.source).Int64())
			require.EqualValues(t, 20, f.balance(t, f.destination).Int64())
			after, afterJournal := qualSP224State(t, f.store)
			require.Equal(t, root, after)
			require.Equal(t, journal, afterJournal)
		})
	}
}

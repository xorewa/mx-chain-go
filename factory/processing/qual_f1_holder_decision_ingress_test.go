package processing

import (
	"math/big"
	"testing"

	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/coordinator"
	"github.com/multiversx/mx-chain-go/process/drwa"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-common-go/parsers"
	"github.com/stretchr/testify/require"
)

// The normal factory reservation is scoped to the admitted synthetic profile,
// not an ordinary or general DRWA deployment. The native transaction type
// exists, but no generic built-in invocation has the original decision owner.
func TestQualF1HolderDecisionOriginalFactoryReservation(t *testing.T) {
	names := []string{drwa.NativeHolderEligibilityFunction, drwa.NativeHolderFinancialCrimeFunction}
	ordinary := qualSP238SShardNode(t, false)
	generic := qualSP238SShardNode(t, true)
	for _, n := range []*qualSP222Shard{ordinary, generic} {
		for _, name := range names {
			_, err := n.builtIns.Get(name)
			require.Error(t, err)
		}
	}
	n := newF2NativeHolderPolicyFactory(t)
	require.NoError(t, n.pcf.bindDRWASetupShardTime(n.hook, n.store))
	parser, err := parsers.NewESDTTransferParser(n.pcf.coreData.InternalMarshalizer())
	require.NoError(t, err)
	kinds, err := coordinator.NewTxTypeHandler(coordinator.ArgNewTxTypeHandler{
		PubkeyConverter: n.pcf.coreData.AddressPubKeyConverter(), ShardCoordinator: n.pcf.bootstrapComponents.ShardCoordinator(),
		BuiltInFunctions: n.builtIns, ArgumentParser: parsers.NewCallArgsParser(), ESDTTransferParser: parser,
		EnableEpochsHandler: n.pcf.coreData.EnableEpochsHandler(),
	})
	require.NoError(t, err)
	// The shard's classifiers as newShardBlockProcessor installs them (owner
	// entry 331, option E'). No original owner is bound on this node.
	stateFree, err := n.pcf.drwaNativeCarrierTxTypes(kinds, n.builtIns)
	require.NoError(t, err)
	execution := n.pcf.drwaExecutionTxTypes(stateFree)
	require.False(t, execution == stateFree)
	require.Error(t, drwa.InstallNativeHolderDecisionOriginals(n.builtIns, n.pcf.drwaSetupShard, n.pcf.drwaHolderDecisionAdmission))
	for _, tc := range []struct {
		name    string
		epoch   uint32
		round   uint64
		message string
	}{{"before", 12, 439, "DRWA not enabled"}, {"enforced", 12, 440, "DRWA native operation refused"}} {
		t.Run(tc.name, func(t *testing.T) {
			_, end, e := qualSP224Evaluate(t, n.hook, qualSP224Header(0, tc.epoch, tc.round, 1234567))
			defer end()
			if tc.round < 440 {
				require.ErrorIs(t, e, drwa.ErrHeaderTimeBeforeEnforcement)
			} else {
				require.NoError(t, e)
			}
			for _, name := range names {
				entry, e := n.builtIns.Get(name)
				require.NoError(t, e)
				require.False(t, entry.IsActive(), "off the user-callable built-in surface (option E')")
				marked, ok := entry.(drwa.NativeOriginal)
				require.True(t, ok && marked.IsDRWANativeOriginal())
				tx := &nativeTx.Transaction{SndAddr: n.sender, RcvAddr: n.another, Value: big.NewInt(0), Data: []byte(name)}
				from, to, _ := kinds.ComputeTransactionTypeInEpoch(tx, tc.epoch)
				require.Equal(t, process.MoveBalance, from, "the inactive name keeps upstream's classification")
				require.Equal(t, from, to)
				// Unbound: classified as the original, refused, never an
				// ordinary success; gas and execution agree.
				for _, shard := range []process.TxTypeHandler{stateFree, execution} {
					from, to, _ = shard.ComputeTransactionTypeInEpoch(tx, tc.epoch)
					require.Equal(t, process.BuiltInFunctionCall, from)
					require.Equal(t, from, to)
				}
				before, e := n.store.RootHash()
				require.NoError(t, e)
				journal := n.store.JournalLen()
				// Ordinary unavailable original context, no decision/certificate
				// is created or submitted, and no positive capability is asserted.
				out, e := entry.ProcessBuiltinFunction(nil, nil, &vmcommon.ContractCallInput{Function: name})
				require.ErrorContains(t, e, tc.message)
				require.Nil(t, out)
				after, e := n.store.RootHash()
				require.NoError(t, e)
				require.Equal(t, before, after)
				require.Equal(t, journal, n.store.JournalLen())
			}
		})
	}
}

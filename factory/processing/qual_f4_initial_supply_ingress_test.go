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

// The installed factory recognizes the approved name as a native built-in
// even before the activation round. Generic dispatch is never the supply
// owner; the active deployment still needs the original's verified plan.
func TestQualF4NativeInitialSupplyFactoryReservation(t *testing.T) {
	ordinary := qualSP238SShardNode(t, false)
	_, err := ordinary.builtIns.Get(drwa.NativeInitialSupplyFunctionName)
	require.Error(t, err)
	// kind is the raw upstream classification, or with shard the two
	// classifications newShardBlockProcessor installs (owner entry 331,
	// option E': state-free for gas and verification, execution for the
	// processors), which must agree here.
	kind := func(node *qualSP222Shard, epoch uint32, shard ...bool) process.TransactionType {
		t.Helper()
		parser, e := parsers.NewESDTTransferParser(node.pcf.coreData.InternalMarshalizer())
		require.NoError(t, e)
		kinds, e := coordinator.NewTxTypeHandler(coordinator.ArgNewTxTypeHandler{
			PubkeyConverter: node.pcf.coreData.AddressPubKeyConverter(), ShardCoordinator: node.pcf.bootstrapComponents.ShardCoordinator(),
			BuiltInFunctions: node.builtIns, ArgumentParser: parsers.NewCallArgsParser(), ESDTTransferParser: parser,
			EnableEpochsHandler: node.pcf.coreData.EnableEpochsHandler(),
		})
		require.NoError(t, e)
		tx := &nativeTx.Transaction{
			SndAddr: node.sender, RcvAddr: node.sender, Value: big.NewInt(0), Data: []byte(drwa.NativeInitialSupplyFunctionName),
		}
		if len(shard) > 0 && shard[0] {
			stateFree, wrapErr := node.pcf.drwaNativeCarrierTxTypes(kinds, node.builtIns)
			require.NoError(t, wrapErr)
			execution := node.pcf.drwaExecutionTxTypes(stateFree)
			require.False(t, execution == stateFree)
			gas, _, _ := stateFree.ComputeTransactionTypeInEpoch(tx, epoch)
			source, destination, _ := execution.ComputeTransactionTypeInEpoch(tx, epoch)
			require.Equal(t, source, destination)
			require.Equal(t, gas, source)
			return source
		}
		source, destination, _ := kinds.ComputeTransactionTypeInEpoch(tx, epoch)
		require.Equal(t, source, destination)
		return source
	}
	require.Equal(t, process.MoveBalance, kind(ordinary, 12), "ordinary deployment keeps native name handling")

	n := qualSP238SShardNode(t, true)
	require.NoError(t, n.pcf.bindDRWASetupShardTime(n.hook, n.store))
	entry, err := n.builtIns.Get(drwa.NativeInitialSupplyFunctionName)
	require.NoError(t, err)
	require.False(t, entry.IsActive(), "off the user-callable built-in surface (owner entry 331, option E')")
	marked, ok := entry.(drwa.NativeOriginal)
	require.True(t, ok && marked.IsDRWANativeOriginal(), "the shard classification recognises the native original")
	owner, err := drwa.NativeInitialSupplyIngressOf(n.builtIns, n.pcf.drwaSetupShard)
	require.NoError(t, err)
	require.Nil(t, owner, "the actual verified supply owner is not installed")
	require.Error(t, drwa.InstallNativeInitialSupplyOriginal(n.builtIns, n.pcf.drwaSetupShard), "no second owner")
	require.Error(t, drwa.BindNativeInitialSupplyIngress(n.builtIns, n.pcf.drwaSetupShard, nil))

	for _, tc := range []struct {
		name    string
		epoch   uint32
		round   uint64
		active  bool
		message string
	}{
		{"before-epoch", 11, 440, false, "DRWA not enabled"},
		{"before-round", 12, 439, false, "DRWA not enabled"},
		{"first-enforced-round", 12, 440, true, "DRWA native operation refused"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, end, e := qualSP224Evaluate(t, n.hook, qualSP224Header(0, tc.epoch, tc.round, 1234567))
			defer end()
			if tc.active {
				require.NoError(t, e)
			} else {
				require.ErrorIs(t, e, drwa.ErrHeaderTimeBeforeEnforcement)
			}
			require.Equal(t, process.MoveBalance, kind(n, tc.epoch), "the inactive name keeps upstream's classification")
			// No original owner is bound on this node: a call naming the
			// original is classified as it, so it is refused, never an
			// ordinary success (drwa.nativeCarrierTxTypes.regulatedOriginal).
			require.Equal(t, process.BuiltInFunctionCall, kind(n, tc.epoch, true), "reserved name never becomes MoveBalance before binding")
			root, e := n.store.RootHash()
			require.NoError(t, e)
			journal := n.store.JournalLen()
			out, e := n.hook.ProcessBuiltInFunction(&vmcommon.ContractCallInput{
				VMInput:       vmcommon.VMInput{CallerAddr: n.sender, CallValue: big.NewInt(0), GasProvided: 100000000},
				RecipientAddr: n.sender, Function: drwa.NativeInitialSupplyFunctionName,
			})
			require.ErrorContains(t, e, tc.message)
			require.Nil(t, out)
			after, e := n.store.RootHash()
			require.NoError(t, e)
			require.Equal(t, root, after)
			require.Equal(t, journal, n.store.JournalLen())
		})
	}
}

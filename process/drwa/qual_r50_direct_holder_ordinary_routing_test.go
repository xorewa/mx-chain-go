package drwa

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/config"
	factoryDisabled "github.com/multiversx/mx-chain-go/factory/disabled"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	"github.com/multiversx/mx-chain-go/process/smartContract/hooks"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/multiversx/mx-chain-vm-common-go/parsers"
	"github.com/stretchr/testify/require"
)

// Use real native call-data/transfer parsers and shard mapping. The store
// contains no registered token or source evidence. Ordinary inputs must not
// be selected as a direct-holder original when no block is being evaluated.
func TestQualR50DirectHolderOrdinaryRoutingWithoutEvaluatedBlock(t *testing.T) {
	store := qualContainmentStore(t)
	t.Cleanup(func() { require.NoError(t, store.Close()) })
	root, err := store.RootHash()
	require.NoError(t, err)
	root = bytes.Clone(root)
	journal := store.JournalLen()
	require.Zero(t, journal)
	unchanged := func(t *testing.T) {
		t.Helper()
		after, err := store.RootHash()
		require.NoError(t, err)
		require.Equal(t, root, after)
		require.Equal(t, journal, store.JournalLen())
	}
	coord, err := sharding.NewMultiShardCoordinator(3, 0)
	require.NoError(t, err)
	transferParser, err := parsers.NewESDTTransferParser(&marshal.GogoProtoMarshalizer{})
	require.NoError(t, err)
	clock := qualHeaderTimeOwner(t)
	o := &NativeDirectHolderOwner{args: ArgsNativeDirectHolderOwner{
		Setup: &SetupShard{args: ArgsSetupShard{Accounts: store, Coordinator: coord},
			source: qualClockSource(clock, store)},
		TransferParser: transferParser,
		Source:         nativeValidation.NativeValidationSource{ArgsParser: smartContract.NewArgumentParser()},
	}}
	address := func(shard byte) []byte {
		a := bytes.Repeat([]byte{0x42}, 32)
		a[len(a)-1] = shard
		return a
	}
	local, remote, third := address(0), address(1), address(2)
	require.Equal(t, uint32(0), coord.ComputeId(local))
	require.Equal(t, uint32(1), coord.ComputeId(remote))
	require.Equal(t, uint32(2), coord.ComputeId(third))
	token := []byte("ESDTTransfer@4f52442d616263646566@01")                     // ORD-abcdef
	applicationCall := append(bytes.Clone(token), []byte("@6465706f736974")...) // deposit
	for _, tc := range []struct {
		name           string
		from, to, data []byte
		want           error
	}{
		{"ordinary endpoint", local, remote, []byte("claimReward"), errDirectHolderRoute},
		{"ordinary application call", local, remote, applicationCall, errDirectHolderRoute},
		{"unrelated shard transfer", remote, third, token, errDirectHolderRoute},
		{"ordinary transfer outside evaluated block", local, remote, token, ErrInactiveHeaderTime},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx := &nativeTx.Transaction{SndAddr: tc.from, RcvAddr: tc.to, Value: new(big.Int), Data: tc.data, GasLimit: 100000}
			selected, err := o.selectedOriginal(tx)
			require.ErrorIs(t, err, tc.want)
			require.Empty(t, selected.token)
			require.Nil(t, selected.header)
			unchanged(t)
			require.False(t, o.SelectOriginal(tx))
			unchanged(t)
		})
	}
	// Regular inbound value / application / token results must be left to
	// their ordinary receiver. In particular a missing header is not a
	// positive source observation.
	for _, data := range [][]byte{nil, []byte("claimReward"), token} {
		sc := &smartContractResult.SmartContractResult{SndAddr: remote, RcvAddr: local, Value: new(big.Int), Data: data}
		selected, err := o.CheckIncomingValueSCR(sc, nil)
		require.NoError(t, err)
		require.False(t, selected)
		unchanged(t)
	}
	// The same ordinary transaction during startup can have evaluated
	// time before the deployment is enabled, or before the native
	// container is provisioned. Both are normal availability conditions.
	_, err = clock.Begin(&block.HeaderV3{Epoch: 10, ShardID: coord.SelfId(), Round: 1, TimestampMs: 1000})
	require.NoError(t, err)
	o.args.NativeContainer = builtInFunctions.NewBuiltInFunctionContainer()
	tx := &nativeTx.Transaction{SndAddr: local, RcvAddr: remote, Value: new(big.Int), Data: token, GasLimit: 100000}
	scr := &smartContractResult.SmartContractResult{SndAddr: remote, RcvAddr: local, Value: new(big.Int), Data: token}
	for _, provisioned := range []bool{false, true} {
		o.args.EnforcedAt = func(uint32, uint64) bool { return provisioned }
		selected, err := o.selectedOriginal(tx)
		require.ErrorIs(t, err, errDirectHolderRoute)
		require.Empty(t, selected.token)
		unchanged(t)
		require.False(t, o.SelectOriginal(tx))
		unchanged(t)
		incoming, err := o.CheckIncomingValueSCR(scr, nil)
		require.NoError(t, err)
		require.False(t, incoming)
		unchanged(t)
	}
	// Provision the genuine transfer identifier reader and an empty native
	// membership projection. An ordinary token remains on the ordinary
	// route when startup completes, without changing any account.
	registry, err := NewShardRegistry(store, coord.SelfId())
	require.NoError(t, err)
	o.args.Classifier = NewShardClassification(registry)
	codec := &marshal.GogoProtoMarshalizer{}
	flags := qualCandidateFlags(t, &config.EpochConfig{}, 0)
	roles, err := builtInFunctions.NewESDTRolesFunc(codec, true)
	require.NoError(t, err)
	transfer, err := builtInFunctions.NewESDTTransferFunc(7, codec, factoryDisabled.NewDisabledGlobalSettingHandler(), coord, roles, flags)
	require.NoError(t, err)
	payable, err := builtInFunctions.NewPayableCheckFunc(&hooks.BlockChainHookImpl{}, flags)
	require.NoError(t, err)
	require.NoError(t, transfer.SetPayableChecker(payable))
	require.NoError(t, o.args.NativeContainer.Add(core.BuiltInFunctionESDTTransfer, transfer))
	// The fresh registry's read-only classification cannot answer until it
	// has loaded the committed snapshot; this is dependency unavailability,
	// not proof that the token is ordinary.
	selected, err := o.selectedOriginal(tx)
	require.ErrorIs(t, err, ErrClassificationUnresolved)
	require.Empty(t, selected.token)
	unchanged(t)
	incoming, err := o.CheckIncomingValueSCR(scr, nil)
	require.ErrorIs(t, err, ErrClassificationUnresolved)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.True(t, incoming)
	unchanged(t)
	t.Run("ordinary SCR cannot bypass unresolved projection", func(t *testing.T) {
		claimed, unresolved := o.CheckIncomingValueSCR(scr, nil)
		require.True(t, claimed)
		require.ErrorIs(t, unresolved, ErrClassificationUnresolved)
		require.ErrorIs(t, unresolved, vm.ErrDRWAExecution)
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(unresolved))
		unchanged(t)
	})
	require.NoError(t, registry.BeginExecution())
	regulated, err := registry.ClassifyToken([]byte("ORD-abcdef"))
	require.NoError(t, err)
	require.False(t, regulated)
	unchanged(t)
	selected, err = o.selectedOriginal(tx)
	require.ErrorIs(t, err, errDirectHolderRoute)
	require.Empty(t, selected.token)
	unchanged(t)
	require.False(t, o.SelectOriginal(tx))
	unchanged(t)
	incoming, err = o.CheckIncomingValueSCR(scr, nil)
	require.NoError(t, err)
	require.False(t, incoming)
	unchanged(t)

	// Ordinary originals on both other participating-shard geometries
	// remain ordinary after classification is available. No execution,
	// authentication, value movement, or protected record is involved.
	localReceiver := bytes.Clone(local)
	localReceiver[0] = 0x43
	require.NotEqual(t, local, localReceiver)
	require.Equal(t, coord.SelfId(), coord.ComputeId(localReceiver))
	for _, tc := range []struct {
		name     string
		from, to []byte
	}{
		{"ordinary same-shard original", local, localReceiver},
		{"ordinary incoming cross-shard original", remote, localReceiver},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ordinary := &nativeTx.Transaction{
				SndAddr: bytes.Clone(tc.from), RcvAddr: bytes.Clone(tc.to),
				Value: new(big.Int), Data: bytes.Clone(token), GasLimit: 100000,
			}
			selected, err := o.selectedOriginal(ordinary)
			require.ErrorIs(t, err, errDirectHolderRoute)
			require.Equal(t, nativeValueOriginal{}, selected)
			unchanged(t)
			require.False(t, o.SelectOriginal(ordinary))
			unchanged(t)
			require.Equal(t, tc.from, ordinary.SndAddr)
			require.Equal(t, tc.to, ordinary.RcvAddr)
			require.Equal(t, token, ordinary.Data)
			require.Zero(t, ordinary.Value.Sign())
			require.Equal(t, uint64(100000), ordinary.GasLimit)
		})
	}
	// A plain local application result is not a cross-shard holder result.
	localResult := &smartContractResult.SmartContractResult{
		SndAddr: local, RcvAddr: address(0), Value: big.NewInt(1), Data: []byte("claimReward"),
	}
	incoming, err = o.CheckIncomingValueSCR(localResult, nil)
	require.NoError(t, err)
	require.False(t, incoming)
	unchanged(t)
	after, err := store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Zero(t, store.JournalLen())
}

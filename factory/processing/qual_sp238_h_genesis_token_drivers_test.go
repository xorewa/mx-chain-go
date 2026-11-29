package processing

import (
	"encoding/binary"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm/systemSmartContracts"
)

// A deployment's genesis can carry a regulated token: registry state that no
// lease-bound registration produced, present before the enforcement block.
// PLANTED here as Lane E's genesis store plants it (count, entry, member) with
// its token record, on a metachain node built by the production factory.
// For that token each of this lane's five driver operations, through the
// system VM, is a user error that hands nothing on and writes nothing to the
// metachain's store - with no header in evaluation, in a block before the
// enforcement epoch, in the first block of the chain (the drivers' own check:
// the node's time source issues no context), and in an enforced block too
// (the genesis token has no acknowledged member, no intent, no phase: the
// state refuses it).
func TestQualSP238NoPhaseDriverActsForAGenesisTokenBeforeEnforcement(t *testing.T) {
	const token = "GENESIS-abcdef"
	genesis, _ := qualSP238HGenesis(t)
	account, err := genesis.LoadAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	system := account.(state.UserAccountHandler)
	require.NoError(t, system.SaveKeyValue([]byte(core.ProtectedKeyPrefix+"DRWA@registry@count"), binary.BigEndian.AppendUint64(nil, 1)))
	require.NoError(t, system.SaveKeyValue(append([]byte(core.ProtectedKeyPrefix+"DRWA@registry@entry@"), make([]byte, 8)...), []byte(token)))
	require.NoError(t, system.SaveKeyValue([]byte(core.ProtectedKeyPrefix+"DRWA@registry@member@"+token), []byte{1}))
	require.NoError(t, genesis.SaveAccount(system))
	contractAccount, err := genesis.LoadAccount(core.ESDTSCAddress)
	require.NoError(t, err)
	record, err := (&marshal.GogoProtoMarshalizer{}).Marshal(&systemSmartContracts.ESDTDataV2{OwnerAddress: drwa.ReservedManagerAddress(),
		TokenName: []byte("GenesisToken"), TickerName: []byte("GENESIS"), TokenType: []byte(core.SemiFungibleESDT)})
	require.NoError(t, err)
	require.NoError(t, contractAccount.(state.UserAccountHandler).SaveKeyValue([]byte(token), record))
	require.NoError(t, genesis.SaveAccount(contractAccount))
	_, err = genesis.Commit()
	require.NoError(t, err)

	lease := qualSP238HLeaseNew(t, genesis)
	meta, owners := lease.node, lease.owners
	marshaller, hasher := meta.pcf.coreData.InternalMarshalizer(), meta.pcf.coreData.Hasher()
	phase := [][]byte{[]byte(drwa.ConvergenceFamilyBootstrap), []byte(drwa.BootstrapReadinessPhase), []byte(token), {0, 0, 0, 0},
		hasher.Compute("an executed header"), []byte("evidence"), {0}, {1}, {2}, {3}, {4}}
	calls := map[string][][]byte{
		drwa.BootstrapStateReplicateFunctionName:  {[]byte(token)},
		drwa.BootstrapStateRedriveFunctionName:    {[]byte(token), {0, 0, 0, 1}},
		drwa.PhaseAcknowledgeFunctionName:         phase,
		drwa.ActivationStateReplicateFunctionName: {[]byte(token)},
		drwa.ActivationStateRedriveFunctionName:   {[]byte(token), {0, 0, 0, 1}},
	}
	swept := 0
	sweep := func(label string) {
		for _, function := range drwa.PhaseDriverFunctionNames() {
			input := qualSP225ESDTCall(function, calls[function]...)
			input.CurrentTxHash, input.GasProvided = hasher.Compute(label+function), 1<<30
			before := meta.user.JournalLen()
			output, runErr := meta.system.RunSmartContractCall(input)
			require.NoError(t, runErr, "%s, %s", label, function)
			qualSP238HDRWARefusal(t, output, "%s, %s", label, function)
			for _, out := range output.OutputAccounts {
				require.Empty(t, out.OutputTransfers, "%s, %s", label, function)
			}
			require.Equal(t, before, meta.user.JournalLen(), "%s, %s: nothing written", label, function)
			swept++
		}
	}
	_, err = meta.hook.EvaluatedHeaderTimeContext()
	require.ErrorIs(t, err, drwa.ErrInactiveHeaderTime)
	sweep("no header in evaluation")
	for _, at := range []struct {
		label    string
		epoch    uint32
		round    uint64
		enforced bool
	}{{"before the enforcement epoch", 11, 500, false}, {"the first block of the chain", 0, 0, false}, {"an enforced block", 12, 500, true}} {
		header := &block.MetaBlockV3{Nonce: 50, Round: at.round, Epoch: at.epoch, TimestampMs: 1234567, ChainID: []byte("unit-chain")}
		raw, marshalErr := marshaller.Marshal(header)
		require.NoError(t, marshalErr)
		require.NoError(t, owners.BeginBlock(header, hasher.Compute(string(raw))))
		require.NoError(t, meta.hook.SetEpochStartHeader(header))
		install, end, beginErr := meta.hook.BeginDRWAHeaderEvaluationForHeader(header)
		require.NoError(t, beginErr, at.label)
		require.NoError(t, install(header), at.label)
		_, contextErr := meta.hook.EvaluatedHeaderTimeContext()
		if at.enforced {
			require.NoError(t, contextErr, at.label)
		} else {
			require.ErrorIs(t, contextErr, drwa.ErrHeaderTimeBeforeEnforcement, at.label)
		}
		sweep(at.label)
		end()
	}
	require.Equal(t, 20, swept)
}

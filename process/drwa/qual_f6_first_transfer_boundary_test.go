package drwa

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	nativeBuiltins "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"
)

// Q14/Q50: the existing F1 synthetic world can OPEN a fungible token, but
// OPEN is not holder admission or permission to install a positive route.
// Inspect the exact three OPEN application stores, not a second world with
// planted OPEN or positive holder heads. No holder proof, price, grant or
// native transaction owner is substituted for the missing dependency.
func TestQualF6FirstTransferOpenBoundary(t *testing.T) {
	profile := f1PendingProfile(t)
	require.True(t, profile.ClassifiedSyntheticQualification)
	require.Zero(t, profile.PositiveAmountBytes, "the present profile expressly omits an admitted positive amount bound")
	f1SetupThroughOpenWithPlan(t, true, []byte("preserve-and-close"), func(o *sp238SOps, shards []*sp238SSetupShard) {
		w, token := o.m, o.i.token
		require.EqualValues(t, core.Fungible, w.ceb.body.tokenType)
		require.Equal(t, []byte("preserve-and-close"), w.ceb.body.closurePlan)
		require.Equal(t, sp238SLifecycle(string(token), 1, "OPEN"), o.lifecycle())
		require.NoError(t, w.origin.VerifyOpenControlCompletion(token, 1, w.ceb.hash))
		require.Len(t, shards, 3)
		for id, shard := range shards {
			require.EqualValues(t, id, shard.shard)
			n := shard.node
			root, journal := qualSP224State(t, n.store)
			require.Zero(t, journal)
			lifecycle := n.value(sp238SLifecycleKey(string(token)))
			require.Equal(t, sp238SLifecycle(string(token), 1, "OPEN"), lifecycle)
			supply, positions := w.sealRecords(shard)
			require.NotEmpty(t, positions)
			supply, positions = bytes.Clone(supply), bytes.Clone(positions)

			// Read only; do not fabricate holder decisions or a canonical
			// finality host. These particular holders have no final heads.
			source, recipient := sp232Holder(shard.shard, 7), sp232Holder(shard.shard, 9)
			records := &pendingFinalRecords{codec: sp238SCodec(t, n.store)}
			for _, holder := range [][]byte{source, recipient} {
				require.Equal(t, shard.shard, n.coord.ComputeId(holder))
				for _, class := range []HolderDecisionClass{HolderEligibilityDecision, HolderFinancialCrimeDecision} {
					key, err := HolderDecisionKey(class, token, holder)
					require.NoError(t, err)
					body, commitment, err := records.final(key)
					require.NoError(t, err)
					require.Empty(t, body)
					require.Empty(t, commitment)
				}
			}
			// F1's setup replica contains a membership marker, not the
			// independently admitted current registry projection required by
			// native dispatch. Exercise the existing unavailable projection
			// refusal on the actual transfer parse, not a fake positive gate.
			creator, err := nativeBuiltins.NewBuiltInFunctionsCreator(routeBuiltinArgs(n.store, n.coord, source))
			require.NoError(t, err)
			require.NoError(t, creator.CreateBuiltInFunctionContainer())
			transfer, err := creator.BuiltInFunctionContainer().Get(core.BuiltInFunctionESDTTransfer)
			require.NoError(t, err)
			gate := NewBuiltInAdmission(NewShardClassification(nil))
			input := &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{
				CallerAddr: bytes.Clone(source), CallValue: big.NewInt(0),
				Arguments: [][]byte{bytes.Clone(token), {1}},
			}, RecipientAddr: bytes.Clone(recipient), Function: core.BuiltInFunctionESDTTransfer}
			err = gate.AdmitBuiltIn(transfer, input)
			require.EqualError(t, err, "DRWA native operation refused")
			require.ErrorIs(t, err, vm.ErrDRWAExecution)
			require.ErrorIs(t, err, ErrClassificationUnresolved)
			after, afterJournal := qualSP224State(t, n.store)
			require.Equal(t, root, after)
			require.Equal(t, journal, afterJournal)
			require.Equal(t, lifecycle, n.value(sp238SLifecycleKey(string(token))))
			afterSupply, afterPositions := w.sealRecords(shard)
			require.Equal(t, supply, afterSupply)
			require.Equal(t, positions, afterPositions)
		}
	})
}

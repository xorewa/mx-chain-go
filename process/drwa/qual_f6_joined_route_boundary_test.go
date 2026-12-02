package drwa

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	nativeBuiltins "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"
)

// Observe the F2 registry/lifecycle and F5 holder native readback on the same
// three stores, before and after reader reconstruction. The public path must
// refuse the now-known regulated identifier, not fail classification. This
// proves closed dispatch, not a signed transaction's holder-specific refusal.
func qualF6JoinedRegistryHolderClosed(t *testing.T, o *sp238SOps, shard *sp238SSetupShard, classifier TokenClassifier, ordinary []byte) {
	t.Helper()
	n, token := shard.node, o.i.token
	root, journal := qualSP224State(t, n.store)
	supply, positions := o.m.sealRecords(shard)
	supply, positions = bytes.Clone(supply), bytes.Clone(positions)
	owner, err := NewHolderDecisionAdmission(ArgsHolderDecisionAdmission{
		Accounts: n.store, Marshaller: n.codec.marshaller, Hasher: n.codec.hasher,
		Coordinator: n.coord, RecordBytes: n.codec.maxBytes, Dependencies: n.gate, Setup: n.withSetup(),
	})
	require.NoError(t, err)
	require.NoError(t, owner.SetHeaderTimeSource(n.hook))
	require.NoError(t, owner.SetFence(n.gate))
	require.ErrorIs(t, n.gate.VerifyHolderDecisionFence(token, 1), ErrHolderDecisionAdmission)
	from, to := sp232Holder(shard.shard, 7), sp232Holder(shard.shard, 9)
	require.Equal(t, shard.shard, n.coord.ComputeId(from))
	require.Equal(t, shard.shard, n.coord.ComputeId(to))
	for _, holder := range [][]byte{from, to} {
		for _, class := range []HolderDecisionClass{HolderEligibilityDecision, HolderFinancialCrimeDecision} {
			raw, commitment, e := owner.ReadLocalFinalHolderHead(class, token, holder)
			require.NoError(t, e)
			require.Empty(t, raw)
			require.Empty(t, commitment)
			_, e = owner.Admit(HolderDecisionRequest{Class: class, Token: token, Holder: holder, CEBEpoch: 1})
			require.EqualError(t, e, "DRWA holder decision is not admitted")
		}
	}
	creator, err := nativeBuiltins.NewBuiltInFunctionsCreator(routeBuiltinArgs(n.store, n.coord, from))
	require.NoError(t, err)
	require.NoError(t, creator.CreateBuiltInFunctionContainer())
	transfer, err := creator.BuiltInFunctionContainer().Get(core.BuiltInFunctionESDTTransfer)
	require.NoError(t, err)
	input := &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{
		CallerAddr: bytes.Clone(from), CallValue: big.NewInt(0),
		Arguments: [][]byte{bytes.Clone(token), {1}},
	}, RecipientAddr: bytes.Clone(to), Function: core.BuiltInFunctionESDTTransfer}
	gate := NewBuiltInAdmission(classifier)
	err = gate.AdmitBuiltIn(transfer, input)
	require.EqualError(t, err, "DRWA regulated token: public native operation denied: ESDTTransfer")
	require.ErrorIs(t, err, ErrRegulatedTokenOperation)
	input.Arguments[0] = bytes.Clone(ordinary)
	require.NoError(t, gate.AdmitBuiltIn(transfer, input), "unregistered ordinary identifier retains native admission")
	after, afterJournal := qualSP224State(t, n.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
	afterSupply, afterPositions := o.m.sealRecords(shard)
	require.Equal(t, supply, afterSupply)
	require.Equal(t, positions, afterPositions)
}

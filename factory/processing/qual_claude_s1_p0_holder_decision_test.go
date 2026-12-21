package processing_test

import (
	"bytes"
	"errors"
	"fmt"
	"math/big"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/vm"
)

// P0 (ErrDRWAExecution sweep S1, 18 Dec, route 2). Red on bfecaa63cbae (each
// case ended in ExecutionFailed with vm.ErrDRWAExecution, the class that
// stops block execution: process/block/preprocess/transactions.go L960-962,
// L1313-1315, L1378-1380). Green after EMSEL E4 (selection by the decision
// original's shape) and BLOCKABORT H1-H4 (content refusals are ordinary
// failed transactions).
//
// On the classified synthetic shard (the configuration of the entry 329 soak
// overlay, ClassifiedSyntheticQualification = true) the creator reserves
// DRWASetEligibilityDecision and DRWASetFinancialCrimeDecision
// (process/drwa/holderNativeDecisionIngress.go). Each case is signed by a
// fresh funded sender and needs no certificate, admitted holder or DRWA
// state. Requirement: never vm.ErrDRWAExecution.
//
// Owner entry 331, option E': the data "<name>@01@02" names no token (its
// first argument is not a decision record), so neither classification of the
// shard selects the original and every case takes upstream's path: the
// outcome is the one the same harness's node without DRWA gives - code,
// error, the sender's nonce, the payer's charge, the sender's and receiver's
// state. The DRWA-selected decision (a record naming a registered token) and
// its ordinary refusals are pinned on a protobuf harness by
// TestQualClaudeSixEPrimeRegisteredTokenIsSelected and in process/drwa
// (qual_r41_holder_native_original_refusal_test.go,
// qual_claude_holder_original_synthetic_test.go): this harness's internal
// marshaller is JSON (testscommon/components/components.go:56), which no
// native record frame decodes with, so on it no decision record names a
// token.
func TestQualClaudeS1P0HolderDecisionOriginalUserBytesMustNotStopTheBlock(t *testing.T) {
	for _, name := range []string{drwa.NativeHolderEligibilityFunction, drwa.NativeHolderFinancialCrimeFunction} {
		decision := func([]byte) string { return name + "@01@02" }
		cases := map[string]claudeS1Case{
			"unadmitted_body":         {data: decision},
			"relayed":                 {data: decision, relayed: true},
			"receiver_on_other_shard": {data: decision, receiverOtherShard: true},
			"nonzero_value":           {data: decision, value: big.NewInt(1)},
			"gas_exactly_move_gas":    {data: decision, exactMoveGas: true},
			"guarded":                 {data: decision, guarded: true},
		}
		for label, c := range cases {
			c := c
			t.Run(name+"/"+label, func(t *testing.T) {
				out := claudeS1NodeOf(t, true).run(t, c)
				want := claudeS1NodeOf(t, false, true).run(t, c)
				t.Logf("%s %s: code=%v err=%v; without DRWA code=%v err=%v", name, label, out.code, out.err, want.code, want.err)
				require.False(t, errors.Is(out.err, vm.ErrDRWAExecution),
					"user bytes reach the block-stopping class (code=%v err=%v)", out.code, out.err)
				require.False(t, out.selected, "not a DRWA original")
				claudeS1RequireUpstream(t, want, out)
			})
		}
	}
}

// claudeS1RequireUpstream: the same case on the DRWA node and on the node
// without DRWA leaves the same observable outcome (fresh senders differ, so
// the accounts are compared by their change).
func claudeS1RequireUpstream(t *testing.T, want, got claudeS1Outcome) {
	t.Helper()
	require.Equal(t, want.code, got.code)
	require.Equal(t, fmt.Sprint(want.err), fmt.Sprint(got.err))
	require.Equal(t, want.fee, got.fee)
	balance := func(a claudeS1Account) *big.Int {
		value, ok := new(big.Int).SetString(a.balance, 10)
		if !ok {
			return big.NewInt(0) // an absent account
		}
		return value
	}
	delta := func(before, after claudeS1Account) string {
		return fmt.Sprintf("nonce+%d balance%+d token=%x->%x root-changed=%v", after.nonce-before.nonce,
			new(big.Int).Sub(balance(after), balance(before)), before.token, after.token, !bytes.Equal(before.root, after.root))
	}
	require.Equal(t, delta(want.senderBefore, want.sender), delta(got.senderBefore, got.sender), "sender")
	require.Equal(t, delta(want.payerBefore, want.payerAt), delta(got.payerBefore, got.payerAt), "payer")
	require.Equal(t, delta(want.recvBefore, want.recv), delta(got.recvBefore, got.recv), "receiver")
}

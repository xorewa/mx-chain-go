package drwa

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// The four gaps Lane S's pre-check of DEFECTS 56 found by mutants M3, M4, M5
// and M7 (evidence/d56_precheck_s_20261130/RESULT.md, probes P1-P3, adopted
// and strengthened here). Every refusal is asserted on the store BEFORE any
// revert: the same journal length and the same root, nothing emitted.

// sp238Untouched runs a call that must be refused with ErrBootstrapState and
// asserts that it journalled nothing and changed no root, with no revert.
func (o *sp238Origin) untouched(label string, run func(*vmcommon.VMOutput) error) {
	o.t.Helper()
	root, journal := qualSP224State(o.t, o.meta.store)
	output := &vmcommon.VMOutput{}
	require.ErrorIs(o.t, run(output), ErrBootstrapState, label)
	require.Empty(o.t, output.OutputAccounts, label)
	after, afterJournal := qualSP224State(o.t, o.meta.store)
	require.Equal(o.t, journal, afterJournal, "%s: nothing journalled", label)
	require.Equal(o.t, root, after, "%s: no write", label)
}

func (o *sp238Origin) outcome(shard uint32) (CarrierOutcomeResult, error) {
	_, _, result, err := o.origin.Outcome(&vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{CallerAddr: registryDeltaSystemAddress(shard),
		CallValue: big.NewInt(0), GasProvided: sp238BootstrapPrice.Success + sp238BootstrapPrice.Completion, CallType: vmData.AsynchronousCallBack,
		Arguments: [][]byte{{byte(vmcommon.Ok)}, []byte(BootstrapStateFunctionName), o.b.call.token}},
		RecipientAddr: bytes.Clone(core.ESDTSCAddress), Function: RegistryAcknowledgmentFunctionName})
	return result, err
}

// M3 (P1): a redrive of an Active token's effect that was never funded is
// refused by the funding read BEFORE the retention writes anything: no
// journal entry, the same root, nothing emitted.
func TestQualSP238AnUnfundedRedriveIsRefusedBeforeAnyWrite(t *testing.T) {
	o := sp238OriginNew(t)
	sp238ActivationRecordOf(t, o, "Active")
	record, err := o.meta.funding.Read(BootstrapStateCarrierClass, o.effect())
	require.NoError(t, err)
	require.Nil(t, record, "no funding record")
	o.untouched("Active, never funded", func(out *vmcommon.VMOutput) error {
		_, e := o.origin.Redrive(out, o.b.call.token, 1, sp279Total(sp238BootstrapPrice, 3))
		return e
	})
}

// M4 (P2): form A for the callback - the outcome of a leg funded under
// BootstrapDeny is applied after the token became Active under the same
// intent; refused, nothing written, for RetiredDeny and for Active of another
// intent.
func TestQualSP238AnOutcomeOfAFundedLegAfterActivation(t *testing.T) {
	total := sp279Total(sp238BootstrapPrice, 3)
	for _, state := range []string{"Active", "RetiredDeny", "Active of another intent"} {
		o := sp238OriginNew(t)
		_, err := o.origin.Replicate(&vmcommon.VMOutput{}, o.b.call.token, total)
		require.NoError(t, err, "%s: funded under BootstrapDeny", state)
		_, err = o.meta.store.Commit()
		require.NoError(t, err)
		sp238ActivationRecordOf(t, o, state)
		if state == "Active" {
			result, outcomeErr := o.outcome(1)
			require.NoError(t, outcomeErr, state)
			require.True(t, result.Applied, "%s: the leg gets its outcome", state)
			continue
		}
		o.untouched(state+" (outcome)", func(*vmcommon.VMOutput) error {
			_, e := o.outcome(1)
			return e
		})
	}
}

// M5, M7 (P3): an Active record under the same intent that is malformed - a
// commitment of another size, or another token's record at this token's key
// - is no Active of this token: the funded leg's redrive is refused, nothing
// written. The CONTROL in the same kind of world, a well-formed Active,
// redrives the leg.
func TestQualSP238AMalformedActiveRecordIsRefusedForAFundedRedrive(t *testing.T) {
	total := sp279Total(sp238BootstrapPrice, 3)
	for label, record := range map[string]func(o *sp238Origin) []byte{
		"control: a well-formed Active": func(o *sp238Origin) []byte {
			return qualRecordFrame(o.b.call.token, o.b.w.x.id, []byte("Active"), bytes.Repeat([]byte{7}, 32))
		},
		"Active with a 31-byte commitment": func(o *sp238Origin) []byte {
			return qualRecordFrame(o.b.call.token, o.b.w.x.id, []byte("Active"), bytes.Repeat([]byte{7}, 31))
		},
		"Active with a 33-byte commitment": func(o *sp238Origin) []byte {
			return qualRecordFrame(o.b.call.token, o.b.w.x.id, []byte("Active"), bytes.Repeat([]byte{7}, 33))
		},
		"Active of another token": func(o *sp238Origin) []byte {
			return qualRecordFrame([]byte("OTHER-abcdef"), o.b.w.x.id, []byte("Active"), bytes.Repeat([]byte{7}, 32))
		},
	} {
		o := sp238OriginNew(t)
		_, err := o.origin.Replicate(&vmcommon.VMOutput{}, o.b.call.token, total)
		require.NoError(t, err)
		qualRecordPut(t, o.meta.store, append([]byte(registrationActivationPrefix), o.b.call.token...), record(o))
		_, err = o.meta.store.Commit()
		require.NoError(t, err)
		if label == "control: a well-formed Active" {
			output := &vmcommon.VMOutput{}
			_, err = o.origin.Redrive(output, o.b.call.token, 1, total)
			require.NoError(t, err, label)
			require.Len(t, sp232Transfers(output), 1, label)
			continue
		}
		o.untouched(label, func(out *vmcommon.VMOutput) error {
			_, e := o.origin.Redrive(out, o.b.call.token, 1, total)
			return e
		})
	}
}

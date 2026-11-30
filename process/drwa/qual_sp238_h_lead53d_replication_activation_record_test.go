package drwa

import (
	"bytes"
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// DEFECTS item 56, form A (lead d of entry 53; basis Part B L387, verbatim:
// "Missing/corrupt association or inconsistent immutable-body/status state
// denies the dependent operation" - a reading, recorded as such). In the
// bootstrap origin's world (registered, member acknowledged, readiness
// established, phase created). This file was the measurement 5ab84e9508,
// which found every Activation record replicated; it is inverted into the
// required behaviour.

// sp238ActivationRecordOf writes the token's Activation record in one of the
// states the tests name.
func sp238ActivationRecordOf(t *testing.T, o *sp238Origin, state string) {
	t.Helper()
	token := o.b.call.token
	key := append([]byte(registrationActivationPrefix), token...)
	other := append([]byte(nil), o.b.w.x.id...)
	other[0] ^= 0xff
	switch state {
	case "(absent)":
		qualRecordPut(t, o.meta.store, key, nil)
	case "BootstrapDeny of another intent":
		qualRecordPut(t, o.meta.store, key, qualRecordFrame(token, other, []byte("BootstrapDeny")))
	case "Active":
		qualRecordPut(t, o.meta.store, key, qualRecordFrame(token, o.b.w.x.id, []byte("Active"), bytes.Repeat([]byte{7}, 32)))
	case "Active of another intent":
		qualRecordPut(t, o.meta.store, key, qualRecordFrame(token, other, []byte("Active"), bytes.Repeat([]byte{7}, 32)))
	default:
		qualRecordPut(t, o.meta.store, key, qualRecordFrame(token, o.b.w.x.id, []byte(state)))
	}
	_, err := o.meta.store.Commit()
	require.NoError(t, err)
}

// The replication, which emits new legs, requires the Activation record to be
// exactly BootstrapDeny under the intent's identifier: the CONTROL replicates
// three funded legs; Active, RetiredDeny, absent and BootstrapDeny under
// another intent are refused - nothing emitted, the store as it was, nothing
// funded.
func TestQualSP238BootstrapStateReplicationRequiresTheExactBootstrapDenyRecord(t *testing.T) {
	total := sp279Total(sp238BootstrapPrice, 3)
	for _, state := range []string{"BootstrapDeny", "Active", "RetiredDeny", "(absent)", "BootstrapDeny of another intent"} {
		o := sp238OriginNew(t)
		sp238ActivationRecordOf(t, o, state)
		if state == "BootstrapDeny" {
			output := &vmcommon.VMOutput{}
			_, err := o.origin.Replicate(output, o.b.call.token, total)
			require.NoError(t, err, "control")
			require.Len(t, output.OutputAccounts, 3, "control: one funded call per shard")
			continue
		}
		o.refused(state, func(out *vmcommon.VMOutput) error { _, e := o.origin.Replicate(out, o.b.call.token, total); return e })
		record, err := o.meta.funding.Read(BootstrapStateCarrierClass, o.effect())
		require.NoError(t, err)
		require.Nil(t, record, "%s: nothing funded", state)
	}
}

// The redrive serves an effect funded earlier: with the effect funded (the
// replication made while BootstrapDeny), a redrive of shard 1 is admitted
// while the Activation record is BootstrapDeny or Active under the same
// intent, and refused for RetiredDeny, absent, BootstrapDeny or Active under
// another intent. Without a funding record an Active token's redrive is
// refused, nothing written.
func TestQualSP238BootstrapStateRedriveServesOnlyAFundedEffectOfThisIntent(t *testing.T) {
	total := sp279Total(sp238BootstrapPrice, 3)
	for _, state := range []string{"BootstrapDeny", "Active", "RetiredDeny", "(absent)", "BootstrapDeny of another intent", "Active of another intent"} {
		o := sp238OriginNew(t)
		_, err := o.origin.Replicate(&vmcommon.VMOutput{}, o.b.call.token, total)
		require.NoError(t, err, "%s: funded while BootstrapDeny", state)
		sp238ActivationRecordOf(t, o, state)
		if state == "BootstrapDeny" || state == "Active" {
			output := &vmcommon.VMOutput{}
			_, err = o.origin.Redrive(output, o.b.call.token, 1, total)
			require.NoError(t, err, "%s: a redrive of the funded effect", state)
			require.Len(t, output.OutputAccounts, 1, "%s: one call for shard 1", state)
			continue
		}
		o.refused(state+" (redrive)", func(out *vmcommon.VMOutput) error { _, e := o.origin.Redrive(out, o.b.call.token, 1, total); return e })
	}

	unfunded := sp238OriginNew(t)
	sp238ActivationRecordOf(t, unfunded, "Active")
	unfunded.refused("Active, no funding record (redrive)", func(out *vmcommon.VMOutput) error {
		_, e := unfunded.origin.Redrive(out, unfunded.b.call.token, 1, total)
		return e
	})
	record, err := unfunded.meta.funding.Read(BootstrapStateCarrierClass, unfunded.effect())
	require.NoError(t, err)
	require.Nil(t, record)
}

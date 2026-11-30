package drwa

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
)

// SP2-17, Lane H's independent re-check of the correction of DEFECTS 41 at
// the CONSUMERS (models L1 R5 and L2 I5, owner decision 102 answer 4: a
// withdrawal "covers the issuer in that scope: every decision version"): the
// bootstrap intent and the registration of an issuer whose decision
// "decision-1" is untouched are REFUSED once ANOTHER version of that issuer's
// decision in the same scope, "decision-2", has been withdrawn.
//
// PLANTED, completed as the product writes it (owner decision 115): the state
// the product leaves after admitting "decision-2" in an earlier epoch and
// withdrawing it in this one - its decision record and its permanent
// withdrawal record (the room of which the admission reserved: the budget
// counts both records and their bytes), the issuer's standing record replaced
// by one, and the withdrawals' count of this epoch raised by one. The CONTROL
// world plants "decision-2" admitted and NOT withdrawn (decision record,
// reserved room counted, standing in force): the same calls are accepted, so
// the refusal is the withdrawal's, not the planted record's.
func TestQualSP217HAWithdrawalOfAnotherVersionRefusesTheIntentAndTheRegistration(t *testing.T) {
	plant := func(withdrawn bool) func(r *sp238Registration, accounts state.AccountsAdapter) {
		return func(r *sp238Registration, accounts state.AccountsAdapter) {
			scope, issuer := r.ctx.admission.scope, r.ctx.issuer
			first := qualA38Split(qualA38Split(r.ctx.intentBody)[10])
			second := append([][]byte(nil), first...)
			second[2] = []byte("decision-2")
			body := qualRecordFrame(second...)
			id := qualScopedHash("DECISION", scope, issuer, []byte("decision-2"))
			decisionKey := append([]byte(scopedAdmissionPrefix+"decision@"), id...)
			tombstoneKey := append([]byte(scopedAdmissionPrefix+"withdrawn@"), id...)
			standingKey := append([]byte(scopedAdmissionPrefix+"standing@"), qualScopedHash("STANDING", scope, issuer)...)
			account, err := accounts.LoadAccount(core.SystemAccountAddress)
			require.NoError(t, err)
			user := account.(state.UserAccountHandler)
			standing, _, err := user.RetrieveValue(standingKey)
			require.NoError(t, err)
			require.Equal(t, make([]byte, 8), standing, "the base world's issuer is in force")
			budget, _, err := user.RetrieveValue([]byte(scopedAdmissionPrefix + "budget"))
			require.NoError(t, err)
			require.Len(t, budget, 32)
			// DEFECTS item 81: a copy. The value RetrieveValue returns may be
			// the stored trie node's own bytes (the fixture's MemDbMock keeps
			// the slice it is given); editing it in place rewrote a committed
			// node, so its parent's hash no longer matched it, and a registry
			// proof through that subtree failed in about 1-3% of the random
			// worlds.
			budget = bytes.Clone(budget)
			// The admission of decision-2: its record and the reserved room of
			// its withdrawal record, counted in records and bytes.
			count, size := binary.BigEndian.Uint64(budget), binary.BigEndian.Uint64(budget[8:])
			binary.BigEndian.PutUint64(budget, count+2)
			binary.BigEndian.PutUint64(budget[8:], size+uint64(len(decisionKey)+len(body)+len(tombstoneKey)+len(body)))
			require.NoError(t, user.SaveKeyValue([]byte(scopedAdmissionPrefix+"budget"), budget))
			require.NoError(t, user.SaveKeyValue(decisionKey, body))
			if withdrawn {
				// The withdrawal of decision-2 in this epoch.
				require.NoError(t, user.SaveKeyValue(tombstoneKey, body))
				require.NoError(t, user.SaveKeyValue(standingKey, []byte{0, 0, 0, 0, 0, 0, 0, 1}))
			}
			require.NoError(t, accounts.SaveAccount(user))
		}
	}
	// The withdrawals' count of the world's epoch raised by one, as the
	// withdrawal of decision-2 in this epoch writes it; the world's header is
	// known once the world is built, so this is written then and committed.
	counted := func(r *sp238Registration) {
		account, err := r.w.store.LoadAccount(core.SystemAccountAddress)
		require.NoError(t, err)
		user := account.(state.UserAccountHandler)
		exempt, _, err := user.RetrieveValue([]byte(scopedAdmissionPrefix + "exempt"))
		require.NoError(t, err)
		require.Len(t, exempt, 16, "the genesis exempt record")
		epoch := uint64(r.w.header.Epoch)
		withdrawals := uint64(0)
		if binary.BigEndian.Uint64(exempt) == epoch {
			withdrawals = binary.BigEndian.Uint64(exempt[8:])
		}
		exempt = make([]byte, 16)
		binary.BigEndian.PutUint64(exempt, epoch)
		binary.BigEndian.PutUint64(exempt[8:], withdrawals+1)
		require.NoError(t, user.SaveKeyValue([]byte(scopedAdmissionPrefix+"exempt"), exempt))
		require.NoError(t, r.w.store.SaveAccount(user))
		_, err = r.w.store.Commit()
		require.NoError(t, err)
	}
	for _, withdrawn := range []bool{false, true} {
		label := map[bool]string{false: "control: decision-2 admitted, not withdrawn", true: "decision-2 withdrawn"}[withdrawn]
		want := map[bool]vmcommon.ReturnCode{false: vmcommon.Ok, true: vmcommon.UserError}[withdrawn]

		intent := sp238IntentNew(t, 0, plant(withdrawn))
		if withdrawn {
			counted(intent)
		}
		intent.install()
		code, err := intent.run()
		assert.NoError(t, err, "intent, %s", label)
		assert.Equal(t, want, code, "intent, %s", label)
		if withdrawn {
			assert.Empty(t, intent.stored(), "intent, %s: nothing retained", label)
		} else {
			assert.NotEmpty(t, intent.stored(), "intent, %s: retained", label)
		}

		registration := sp238RegistrationNew(t, 1000, plant(withdrawn))
		if withdrawn {
			counted(registration)
		}
		registration.install()
		code, err = registration.run()
		assert.NoError(t, err, "registration, %s", label)
		assert.Equal(t, want, code, "registration, %s", label)
		if withdrawn {
			assert.Equal(t, "OPEN", registration.status(), "registration, %s: the intent stays OPEN", label)
			assert.Zero(t, registration.count(), "registration, %s: nothing registered", label)
		} else {
			assert.EqualValues(t, 1, registration.count(), "registration, %s: registered", label)
		}
	}
}

// SP2-17, Lane H's re-check of model L6 N-W1 THROUGH THE OPERATION (owner
// decisions 106, 114 item 7, 115, 117): with the node's limits set to what
// the budget already holds in every dimension at once - records, retained
// bytes and the epoch's rate - so that every other writer of a new record is
// full, the issuer's withdrawal through the processor goes through: Ok, its
// permanent record written, the standing record replaced by one, the budget
// record unchanged byte for byte (the room was reserved at the admission),
// and the withdrawals' count of this epoch raised by exactly one.
// The world's budget is read, not assumed: its count, size and rate become
// the limits; the rate is made the epoch's by writing the budget's rate epoch
// as the world's epoch at a rate of one, then the limit one.
func TestQualSP217HAWithdrawalThroughTheOperationIsNotRefusedByAFullBudgetAndIsCounted(t *testing.T) {
	w := sp238WithdrawalNew(t, 0, nil, nil)
	w.arm(3000000)
	epoch := uint64(w.w.header.Epoch)
	account, err := w.w.store.LoadAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	user := account.(state.UserAccountHandler)
	budget, _, err := user.RetrieveValue([]byte(scopedAdmissionPrefix + "budget"))
	require.NoError(t, err)
	require.Len(t, budget, 32)
	budget = append([]byte(nil), budget...)
	binary.BigEndian.PutUint64(budget[16:], epoch)
	binary.BigEndian.PutUint64(budget[24:], 1)
	require.NoError(t, user.SaveKeyValue([]byte(scopedAdmissionPrefix+"budget"), budget))
	require.NoError(t, w.w.store.SaveAccount(user))
	_, err = w.w.store.Commit()
	require.NoError(t, err)
	count, size := binary.BigEndian.Uint64(budget), binary.BigEndian.Uint64(budget[8:])
	w.w.candidate.ingress.args.Limits = RegistrationResourceLimits{Records: count, RetainedBytes: size, NewRecordsPerEpoch: 1}
	exemptBefore := w.system([]byte(scopedAdmissionPrefix + "exempt"))
	require.Len(t, exemptBefore, 16)
	before := uint64(0)
	if binary.BigEndian.Uint64(exemptBefore) == epoch {
		before = binary.BigEndian.Uint64(exemptBefore[8:])
	}
	require.Empty(t, w.withdrawn())

	code, err := w.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code, "not refused by a budget full in records, bytes and rate")
	require.NotEmpty(t, w.withdrawn(), "its permanent record")
	require.Equal(t, budget, w.system([]byte(scopedAdmissionPrefix+"budget")), "the budget record unchanged: the room was reserved")
	exempt := w.system([]byte(scopedAdmissionPrefix + "exempt"))
	require.Equal(t, epoch, binary.BigEndian.Uint64(exempt), "the count is of this epoch")
	require.Equal(t, before+1, binary.BigEndian.Uint64(exempt[8:]), "counted once")
	t.Logf("SP2-17_H_RECHECK budget count %d size %d rate 1/1 at epoch %d: withdrawal Ok, withdrawals' count %d -> %d", count, size, epoch, before, before+1)
}

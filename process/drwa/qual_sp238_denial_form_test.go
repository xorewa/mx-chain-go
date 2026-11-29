package drwa

import (
	"bytes"
	"encoding/binary"
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
)

// DEFECTS item 24 (Part A L2387, "Native failed-transaction fee/nonce
// semantics remain applicable"): a registration the retained budget cannot
// hold — the three records its consumption retains — is refused before its
// creator runs and ends as an ordinary denial of the call with nothing of it
// left; the same original registers once the budget admits it.
func TestQualSP238RegistrationBeyondTheRetainedBudgetIsAnOrdinaryDenial(t *testing.T) {
	r := sp238RegistrationNew(t, 1000, func(_ *sp238Registration, accounts state.AccountsAdapter) {
		budget := make([]byte, 32)
		binary.BigEndian.PutUint64(budget, 1)
		binary.BigEndian.PutUint64(budget[8:], 1<<20)
		sp238Put(t, accounts, []byte(scopedAdmissionPrefix+"budget"), budget)
	})
	r.install()
	code, err := r.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.UserError, code)
	require.Zero(t, r.count())
	require.Equal(t, "OPEN", r.status())
	require.Empty(t, r.w.candidate.view.added)
	// The native denial of a call that carried value: exactly the return of
	// that value to the sender, and nothing of the registration handed on.
	results := r.w.results()
	require.Len(t, results, 1)
	require.Equal(t, r.ctx.issuer, results[0].GetRcvAddr())
	require.EqualValues(t, 1000, results[0].GetValue().Int64())
	require.NotContains(t, string(results[0].GetData()), "DRWA")
	// The same original again, once the budget admits it, registers: the
	// denial left the lease, the intent and the store usable.
	budget := make([]byte, 32)
	binary.BigEndian.PutUint64(budget, 1)
	binary.BigEndian.PutUint64(budget[8:], uint64(len(scopedAdmissionPrefix+"budget")+32))
	sp238Put(t, r.w.store, []byte(scopedAdmissionPrefix+"budget"), budget)
	code, err = r.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	require.EqualValues(t, 1, r.count())
	require.Equal(t, "CONSUMED", r.status())
}

// A node whose field bound is close to its record bound (a limit set the
// configuration's validation admits: it does not relate the two): a creation
// body whose family field fits the field bound but whose creation profile no
// longer fits a record is an ordinary denial of the registration, for every
// family length in the window. (Found by the second reader of this row's
// coverage reasons: the profile's frame is bounded by the record bound, the
// family only by the field bound.)
func TestQualSP238RegistrationWithAFamilyTheProfileCannotFrameIsAnOrdinaryDenial(t *testing.T) {
	for _, length := range []int{3900, 3950, 3980, 4000, 4010, 4020} {
		r := sp238RegistrationNew(t, 1000, func(r *sp238Registration, _ state.AccountsAdapter) {
			creation := qualA38Split(r.creation)
			creation[1] = bytes.Repeat([]byte{'F'}, length)
			r.creation = sp238LongFrame(creation...)
		})
		r.install()
		r.w.candidate.ingress.args.FieldBytes = 4090
		code, err := r.run()
		require.NoError(t, err, "family of %d bytes", length)
		require.Equal(t, vmcommon.UserError, code, "family of %d bytes", length)
		require.Zero(t, r.count())
		require.Equal(t, "OPEN", r.status())
	}
}

// sp238LongFrame frames fields in the records' one form without the test
// framing helper's own bound.
func sp238LongFrame(fields ...[]byte) []byte {
	var out []byte
	for _, field := range fields {
		out = append(out, 0x0a)
		n := len(field)
		for n >= 0x80 {
			out = append(out, byte(n)|0x80)
			n >>= 7
		}
		out = append(out, byte(n))
		out = append(out, field...)
	}
	return out
}

// The same for the ticker: under a field bound near the record bound, a
// creation body whose ticker fits the field bound but whose consumption
// records (they hold the token identifier the creator would derive from it)
// no longer fit a record is an ordinary denial before the creator runs.
func TestQualSP238RegistrationWithATickerItsRecordsCannotHoldIsAnOrdinaryDenial(t *testing.T) {
	for _, length := range []int{1500, 2000, 2400, 2800, 3200} {
		r := sp238RegistrationNew(t, 1000, func(r *sp238Registration, _ state.AccountsAdapter) {
			creation := qualA38Split(r.creation)
			creation[4] = bytes.Repeat([]byte{'T'}, length)
			r.creation = sp238LongFrame(creation...)
		})
		r.install()
		r.w.candidate.ingress.args.FieldBytes = 4090
		code, err := r.run()
		require.NoError(t, err, "ticker of %d bytes", length)
		require.Equal(t, vmcommon.UserError, code, "ticker of %d bytes", length)
		require.Zero(t, r.count())
		require.Equal(t, "OPEN", r.status())
	}
}

package drwa

import (
	"bytes"
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
)

// An OPEN intent whose record is close to the record bound of 4,096 bytes.
// The CANCELLED record is five bytes longer than the OPEN one, so the
// question is whether an intent can be held OPEN that can never be
// cancelled. It cannot: an intent is read by recomputing its identity, whose
// preimage (the payload tag and the body) is 26 bytes longer than the OPEN
// record, so the largest OPEN record that can be read - and stored by the
// intent ingress, which computes the same identity - is 4,070 bytes, and its
// CANCELLED record of 4,075 fits. Through the processor, for planted OPEN
// records from 3,696 bytes to the bound in steps of two: up to 4,070 the
// intent is cancelled; above it the record cannot be read and the call is an
// ordinary denial (never the fatal class) that leaves the record as it was.
func TestQualSP238EveryReadableOpenIntentNearTheRecordBoundCanBeCancelled(t *testing.T) {
	sized := func(r *sp238Registration, accounts state.AccountsAdapter, record int) {
		intent := qualA38Split(r.ctx.intentBody)
		base := len(sp238LongFrame(sp238LongFrame(intent...), []byte("OPEN"), nil))
		require.Greater(t, record, base+2)
		// Two bytes of the difference are the longer length prefixes; the
		// exact size is asserted below.
		intent[14] = append(bytes.Clone(intent[14]), bytes.Repeat([]byte{'n'}, record-base)...)
		for len(sp238LongFrame(sp238LongFrame(intent...), []byte("OPEN"), nil)) > record {
			intent[14] = intent[14][:len(intent[14])-1]
		}
		body := sp238LongFrame(intent...)
		r.ctx.intentBody = body
		r.ctx.intentHash = qualA38Hash(sp238LongFrame([]byte("DRWA/BOOTSTRAP_INTENT_PAYLOAD/v1"), body))
		r.ctx.intentID = qualA38Hash(sp238LongFrame([]byte("DRWA/BOOTSTRAP_INTENT/v1"), r.ctx.network, r.ctx.issuer, r.ctx.programme, intent[3], r.ctx.intentHash))
		open := sp238LongFrame(body, []byte("OPEN"), nil)
		require.Len(t, open, record)
		sp238Put(t, accounts, append([]byte(registrationIntentPrefix), r.ctx.intentID...), open)
	}
	cancelled, refused, firstRefused := 0, 0, 0
	for record := 3696; record <= 4096; record += 2 {
		w := sp238CancellationNew(t, 0, nil, func(w *sp238Withdrawal, accounts state.AccountsAdapter) { sized(w.sp238Registration, accounts, record) })
		w.armCancellation(3000000)
		before := w.stored()
		require.Len(t, before, record)
		code, err := w.run()
		require.NoError(t, err, "an OPEN record of %d bytes", record)
		fits := record <= 4070
		if fits {
			require.Equal(t, vmcommon.Ok, code, "an OPEN record of %d bytes", record)
			require.Equal(t, "CANCELLED", w.status())
			cancelled++
			continue
		}
		require.Equal(t, vmcommon.UserError, code, "an OPEN record of %d bytes", record)
		require.Equal(t, before, w.stored(), "an OPEN record of %d bytes stays as it was", record)
		refused++
		if firstRefused == 0 {
			firstRefused = record
		}
	}
	t.Logf("SP2-38_NEAR_BOUND cancelled %d; refused %d, from an OPEN record of %d bytes", cancelled, refused, firstRefused)
	require.NotZero(t, cancelled)
	require.NotZero(t, refused)
	require.Equal(t, 4072, firstRefused)
}

// The same edge for registration. The records a registration writes are
// longer than the OPEN record: CONSUMED carries the token identifier, and the
// association repeats the intent body with the token, the identity, the
// digest and the manager. So an intent the ingress can store may be too large
// ever to be registered. Through the processor, with the intent's nonce
// padded and the three certificates signed over the re-sized intent, for OPEN
// records from 3,860 bytes to the largest readable one (4,070) in steps of
// two: below the edge the token is registered; from the edge on the call is
// an ordinary denial BEFORE the native creator runs (never the fatal class),
// nothing is created and the intent stays OPEN as it was - and, by the test
// above, can still be cancelled.
func TestQualSP238AnIntentTooLargeToBeRegisteredIsAnOrdinaryDenialAndStaysOpen(t *testing.T) {
	registered, refused, firstRefused := 0, 0, 0
	for record := 3860; record <= 4070; record += 2 {
		r := sp238RegistrationNew(t, 1000, func(r *sp238Registration, accounts state.AccountsAdapter) {
			intent := qualA38Split(r.ctx.intentBody)
			base := len(sp238LongFrame(sp238LongFrame(intent...), []byte("OPEN"), nil))
			intent[3] = append(bytes.Clone(intent[3]), bytes.Repeat([]byte{'n'}, record-base)...)
			for len(sp238LongFrame(sp238LongFrame(intent...), []byte("OPEN"), nil)) > record {
				intent[3] = intent[3][:len(intent[3])-1]
			}
			body := sp238LongFrame(intent...)
			r.ctx.intentBody = body
			r.ctx.intentHash = qualA38Hash(sp238LongFrame([]byte("DRWA/BOOTSTRAP_INTENT_PAYLOAD/v1"), body))
			r.ctx.intentID = qualA38Hash(sp238LongFrame([]byte("DRWA/BOOTSTRAP_INTENT/v1"), r.ctx.network, r.ctx.issuer, r.ctx.programme, intent[3], r.ctx.intentHash))
			open := sp238LongFrame(body, []byte("OPEN"), nil)
			require.Len(t, open, record)
			sp238Put(t, accounts, append([]byte(registrationIntentPrefix), r.ctx.intentID...), open)
			r.certificates.admission = r.sign(qualR3Message(r.ctx, "REGISTER_TOKEN_ADMISSION", 950, 1040), "REGISTER_TOKEN_ADMISSION")
			r.certificates.possession = r.sign(qualR3Message(r.ctx, "PROGRAM_ADMINISTRATION", 950, 1040), "PROGRAM_ADMINISTRATION")
			r.certificates.independent = r.sign(qualA38Message(t, r.ctx, 950, 1040), "REGISTER_TOKEN")
		})
		r.install()
		before := r.stored()
		code, err := r.run()
		require.NoError(t, err, "an OPEN record of %d bytes", record)
		if code == vmcommon.Ok {
			require.Zero(t, refused, "an OPEN record of %d bytes is registered above the edge", record)
			require.EqualValues(t, 1, r.count())
			require.Equal(t, "CONSUMED", r.status())
			registered++
			continue
		}
		require.Equal(t, vmcommon.UserError, code, "an OPEN record of %d bytes", record)
		require.Zero(t, r.count())
		require.Empty(t, r.w.candidate.view.added, "the creator did not run")
		require.Equal(t, before, r.stored(), "an OPEN record of %d bytes stays as it was", record)
		refused++
		if firstRefused == 0 {
			firstRefused = record
		}
	}
	t.Logf("SP2-38_NEAR_BOUND registered %d; refused %d, from an OPEN record of %d bytes", registered, refused, firstRefused)
	require.NotZero(t, registered)
	require.NotZero(t, refused, "the edge exists: a storable intent that cannot be registered")
}

// The intent transaction at the same edge. An intent body is accepted as a
// frame up to the record bound, but its identity preimage is 37 bytes longer
// than the body; a body whose preimage does not fit is an ordinary denial
// and nothing is retained. The largest stored OPEN record is therefore the
// 4,070 bytes the two tests above start from. Bodies from 3,960 to 4,096
// bytes in steps of one, the proofs written over each.
func TestQualSP238AnIntentBodyNearTheRecordBound(t *testing.T) {
	stored, refused, largest, firstRefused := 0, 0, 0, 0
	for size := 3960; size <= 4096; size++ {
		r := sp238IntentNew(t, 0, func(r *sp238Registration, _ state.AccountsAdapter) {
			intent := qualA38Split(r.ctx.intentBody)
			intent[3] = append(bytes.Clone(intent[3]), bytes.Repeat([]byte{'n'}, size-len(sp238LongFrame(intent...)))...)
			for len(sp238LongFrame(intent...)) > size {
				intent[3] = intent[3][:len(intent[3])-1]
			}
			body := sp238LongFrame(intent...)
			require.Len(t, body, size)
			r.ctx.intentBody = body
			r.ctx.intentHash = qualA38Hash(sp238LongFrame([]byte("DRWA/BOOTSTRAP_INTENT_PAYLOAD/v1"), body))
			r.ctx.intentID = qualA38Hash(sp238LongFrame([]byte("DRWA/BOOTSTRAP_INTENT/v1"), r.ctx.network, r.ctx.issuer, r.ctx.programme, intent[3], r.ctx.intentHash))
		})
		r.install()
		count, _ := r.budget()
		code, err := r.run()
		require.NoError(t, err, "a body of %d bytes", size)
		after, _ := r.budget()
		if code == vmcommon.Ok {
			require.Zero(t, refused, "a body of %d bytes is stored above the edge", size)
			require.Equal(t, sp238LongFrame(r.ctx.intentBody, []byte("OPEN"), nil), r.stored())
			require.Equal(t, count+1, after)
			stored++
			largest = len(r.stored())
			continue
		}
		require.Equal(t, vmcommon.UserError, code, "a body of %d bytes", size)
		require.Empty(t, r.stored(), "a body of %d bytes", size)
		require.Equal(t, count, after)
		refused++
		if firstRefused == 0 {
			firstRefused = size
		}
	}
	t.Logf("SP2-38_NEAR_BOUND intent bodies stored %d (largest OPEN record %d bytes); refused %d, from a body of %d bytes", stored, largest, refused, firstRefused)
	require.Equal(t, 100, stored)
	require.Equal(t, 4070, largest, "the largest OPEN record the ingress stores")
	require.Equal(t, 4060, firstRefused, "the first body whose identity preimage does not fit")
}

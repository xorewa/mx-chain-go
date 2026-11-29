package drwa

import (
	stded "crypto/ed25519"
	"encoding/hex"
	"fmt"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/state"
)

// SP2-38 deliverable 5: the cancellation of an unused Bootstrap Intent as a
// transaction (Part A L2179-2191), on the withdrawal test's seeded world: an
// OPEN intent of the sender under a stored decision, the admission head, the
// genesis plane record. One certificate of the scope's current admission set,
// kind "cancellation", over {domain, intent_id, intent_hash}. Through the real
// processor.

// cancellationRequest is the scoped request of the cancellation, written here
// from the clause and SP2-27's row.
func (w *sp238Withdrawal) cancellationRequest() scopedAuthorityRequest {
	commitment := qualRecordFrame([]byte("DRWA/BOOTSTRAP_INTENT_CANCEL/experimental1"), []byte(sp238Domain), w.ctx.intentID, w.ctx.intentHash)
	return scopedAuthorityRequest{use: scopedUnusedIntentCancellation, phase: scopedDirect, locus: core.MetachainShardId, targetShard: core.MetachainShardId,
		domain: []byte(sp238Domain), scope: w.scope, subject: w.ctx.intentID, action: w.ctx.intentID, owner: w.ctx.issuer,
		digest: qualA38Hash(commitment)}
}

func sp238CancellationNew(t *testing.T, value int64, certificate func(w *sp238Withdrawal) []byte, seed func(w *sp238Withdrawal, accounts state.AccountsAdapter)) *sp238Withdrawal {
	t.Helper()
	w := &sp238Withdrawal{certificate: certificate}
	base := &sp238Registration{t: t, supported: true, domain: sp238Domain, value: big.NewInt(value), certificates: &sp238Certificates{}, intentGas: 5000000}
	w.sp238Registration = base
	sp238WorldFrom(t, base, func(r *sp238Registration, accounts state.AccountsAdapter) {
		w.scope = r.ctx.admission.scope
		w.decision = qualA38Split(r.ctx.intentBody)[10]
		w.id = qualScopedHash("DECISION", w.scope, r.ctx.issuer, []byte("decision-1"))
		w.outer = qualScopedHash("VERSION", w.scope, nil, r.ctx.admission.body)
		sp238Put(t, accounts, []byte(genesisPlaneKey), append(append([]byte("NORMAL"), make([]byte, 8)...), make([]byte, 32)...))
		if seed != nil {
			seed(w, accounts)
		}
	}, func(r *sp238Registration) []byte {
		raw := w.certificate
		if raw == nil {
			raw = func(w *sp238Withdrawal) []byte {
				return w.signed(w.cancellationRequest(), "cancellation", 0, 950, 1040, r.keys["REGISTER_TOKEN_ADMISSION"], 0, 2, 4)
			}
		}
		return []byte(fmt.Sprintf("%s@%s@%s", IntentCancellationFunctionName, hex.EncodeToString(r.ctx.intentID), hex.EncodeToString(raw(w))))
	})
	return w
}

func (w *sp238Withdrawal) armCancellation(gas uint64) {
	w.t.Helper()
	ingress := w.install()
	operation, err := ingress.IntentCancellationOperation(gas, 100)
	require.NoError(w.t, err)
	w.w.candidate.operations = &leaseOperations{run: map[string]LeaseOperation{IntentCancellationFunctionName: operation}}
}

func TestQualSP238UnusedIntentCancellationFromItsTransaction(t *testing.T) {
	w := sp238CancellationNew(t, 0, nil, nil)
	w.armCancellation(3000000)
	require.Equal(t, "OPEN", w.status())
	count, size := w.budget()
	code, err := w.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	require.Equal(t, qualRecordFrame(w.ctx.intentBody, []byte("CANCELLED"), nil), w.stored(), "the same immutable body, CANCELLED, no token")
	afterCount, afterSize := w.budget()
	require.Equal(t, count, afterCount, "no new record")
	require.Equal(t, size+uint64(len("CANCELLED")-len("OPEN")), afterSize, "the record's growth is charged")
	require.Zero(t, w.count())
	require.Empty(t, w.w.results())

	// Irreversible: the same transaction again is refused and changes nothing.
	code, _ = w.run()
	require.NotEqual(t, vmcommon.Ok, code)
	require.Equal(t, "CANCELLED", w.status())
	again, _ := w.budget()
	require.Equal(t, afterCount, again)
}

func TestQualSP238UnusedIntentCancellationRefusalsThroughTheProcessor(t *testing.T) {
	admission := func(w *sp238Withdrawal) []stded.PrivateKey { return w.keys["REGISTER_TOKEN_ADMISSION"] }
	cases := map[string]struct {
		value       int64
		certificate func(w *sp238Withdrawal) []byte
		seed        func(w *sp238Withdrawal, accounts state.AccountsAdapter)
		arrange     func(w *sp238Withdrawal)
		status      string
	}{
		"two signatures of five": {certificate: func(w *sp238Withdrawal) []byte {
			return w.signed(w.cancellationRequest(), "cancellation", 0, 950, 1040, admission(w), 0, 2)
		}},
		"signed by the proposed administration": {certificate: func(w *sp238Withdrawal) []byte {
			return w.signed(w.cancellationRequest(), "cancellation", 0, 950, 1040, w.keys["PROGRAM_ADMINISTRATION"], 0, 2, 4)
		}},
		"a withdrawal certificate": {certificate: func(w *sp238Withdrawal) []byte {
			return w.signed(w.cancellationRequest(), "withdrawal", 0, 950, 1040, admission(w), 0, 2, 4)
		}},
		"a certificate of the decision's withdrawal": {certificate: func(w *sp238Withdrawal) []byte {
			return w.signed(w.request(), "withdrawal", 0, 950, 1040, admission(w), 0, 2, 4)
		}},
		"a certificate of another intent": {certificate: func(w *sp238Withdrawal) []byte {
			r := w.cancellationRequest()
			other := qualA38Hash([]byte("another intent"))
			r.subject, r.action = other, other
			return w.signed(r, "cancellation", 0, 950, 1040, admission(w), 0, 2, 4)
		}},
		"a certificate over another digest of the intent": {certificate: func(w *sp238Withdrawal) []byte {
			r := w.cancellationRequest()
			r.digest = qualA38Hash(qualRecordFrame([]byte("DRWA/BOOTSTRAP_INTENT_CANCEL/experimental1"), []byte(sp238Domain), w.ctx.intentID, w.ctx.intentID))
			return w.signed(r, "cancellation", 0, 950, 1040, admission(w), 0, 2, 4)
		}},
		"a certificate expired at the block": {certificate: func(w *sp238Withdrawal) []byte {
			return w.signed(w.cancellationRequest(), "cancellation", 0, 900, 999, admission(w), 0, 2, 4)
		}},
		"a certificate not yet valid at the block": {certificate: func(w *sp238Withdrawal) []byte {
			return w.signed(w.cancellationRequest(), "cancellation", 0, 1001, 1090, admission(w), 0, 2, 4)
		}},
		"a certificate that is no frame": {certificate: func(*sp238Withdrawal) []byte { return []byte("certificate") }},
		"the intent is already consumed": {seed: func(w *sp238Withdrawal, accounts state.AccountsAdapter) {
			sp238Put(t, accounts, append([]byte(registrationIntentPrefix), w.ctx.intentID...),
				qualRecordFrame(w.ctx.intentBody, []byte("CONSUMED"), []byte("TOKEN-abcdef")))
		}, status: "CONSUMED"},
		"no admission head in the state": {seed: func(w *sp238Withdrawal, accounts state.AccountsAdapter) {
			sp238Put(t, accounts, append([]byte(scopedAdmissionPrefix+"current@"), qualScopedHash("SCOPE", w.scope, []byte("REGISTER_TOKEN_ADMISSION"))...), nil)
		}},
		"no plane record": {seed: func(_ *sp238Withdrawal, accounts state.AccountsAdapter) {
			sp238Put(t, accounts, []byte(genesisPlaneKey), nil)
		}},
		"attached value": {value: 1},
		"the node's member bound is below a set's five members": {arrange: func(w *sp238Withdrawal) { w.w.candidate.ingress.args.MaxMembers = 4 }},
		"the node has no deployment identity":                   {arrange: func(w *sp238Withdrawal) { w.domain = "" }},
		"the node's domain is another network's":                {arrange: func(w *sp238Withdrawal) { w.domain = "another-domain" }},
	}
	for label, c := range cases {
		w := sp238CancellationNew(t, c.value, c.certificate, c.seed)
		w.armCancellation(3000000)
		if c.arrange != nil {
			c.arrange(w)
		}
		before := w.stored()
		count, size := w.budget()
		code, runErr := w.run()
		assert.NoError(t, runErr, label)
		assert.Equal(t, vmcommon.UserError, code, label)
		require.Equal(t, before, w.stored(), label)
		afterCount, afterSize := w.budget()
		require.Equal(t, count, afterCount, label)
		require.Equal(t, size, afterSize, label)
	}

	// More gas than the call has; a node without the operation; the
	// operation's construction.
	w := sp238CancellationNew(t, 0, nil, nil)
	w.armCancellation(1 << 40)
	code, _ := w.run()
	require.NotEqual(t, vmcommon.Ok, code)
	require.Equal(t, "OPEN", w.status())
	w = sp238CancellationNew(t, 0, nil, nil)
	ingress := w.install()
	code, err := w.run()
	require.ErrorIs(t, err, process.ErrTransactionNotExecutable)
	require.Equal(t, vmcommon.UserError, code)
	for label, build := range map[string]func() (LeaseOperation, error){
		"no price":          func() (LeaseOperation, error) { return ingress.IntentCancellationOperation(0, 100) },
		"no validity bound": func() (LeaseOperation, error) { return ingress.IntentCancellationOperation(1, 0) },
		"no ingress":        func() (LeaseOperation, error) { return (*RegistrationIngress)(nil).IntentCancellationOperation(1, 100) },
	} {
		operation, buildErr := build()
		require.ErrorIs(t, buildErr, ErrRegistrationIngress, label)
		require.Nil(t, operation, label)
	}
}

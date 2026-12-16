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

// SP2-38 deliverable 5: the admission withdrawal as a transaction. The world
// is the registration world's seeded state (the admission head and its
// version, the stored decision of the transaction's sender, an OPEN intent
// under that decision) with the scope's current pointer and the genesis plane
// record; the transaction is DRWAWithdrawAdmission with one certificate of
// the scope's current admission set. Through the real processor.

type sp238Withdrawal struct {
	*sp238Registration
	scope, decision, id, outer []byte
	certificate                func(r *sp238Withdrawal) []byte
}

// request is the scoped request of this withdrawal, written from row P04 and
// the records' digest rule, not taken from the product.
func (w *sp238Withdrawal) request() scopedAuthorityRequest {
	return scopedAuthorityRequest{use: scopedAdmissionWithdrawal, phase: scopedDirect, locus: core.MetachainShardId, targetShard: core.MetachainShardId,
		domain: []byte(sp238Domain), scope: w.scope, subject: w.id, action: w.id, owner: w.ctx.issuer,
		digest: qualScopedHash("WITHDRAW", w.scope, w.id, w.decision, w.outer)}
}

// signed returns the certificate frame of the admission set over r, kind
// "withdrawal", for [notBefore, until], signed by the given members' keys.
func (w *sp238Withdrawal) signed(r scopedAuthorityRequest, kind string, version, notBefore, until uint64, keys []stded.PrivateKey, signers ...uint64) []byte {
	set := w.ctx.admission
	source := &qualSP227Source{}
	source.v.current = map[string]scopedAuthoritySet{scopedIPAA: {id: set.setID, hash: set.bodyHash, version: version}}
	proof := scopedAuthorityProof{requirement: scopedAuthorityRequirement{scopedIPAA, kind, scopedCurrent}, id: set.setID, hash: set.bodyHash,
		version: version, notBefore: HeaderMilliseconds(notBefore), until: HeaderMilliseconds(until)}
	digest, err := source.ScopedAuthoritySigningDigest(r, proof)
	require.NoError(w.t, err)
	var indices, signatures [][]byte
	for _, signer := range signers {
		indices = append(indices, qualA38U64(signer))
		signatures = append(signatures, stded.Sign(keys[signer], digest))
	}
	return qualRecordFrame(set.setID, set.bodyHash, qualA38U64(version), qualA38U64(notBefore), qualA38U64(until),
		qualRecordFrame(indices...), qualRecordFrame(signatures...))
}

func sp238WithdrawalNew(t *testing.T, value int64, certificate func(w *sp238Withdrawal) []byte, seed func(w *sp238Withdrawal, accounts state.AccountsAdapter)) *sp238Withdrawal {
	t.Helper()
	w := &sp238Withdrawal{certificate: certificate}
	base := &sp238Registration{t: t, supported: true, domain: sp238Domain, value: big.NewInt(value), certificates: &sp238Certificates{}, intentGas: 5000000}
	// The test world is this value from the start: the transaction's data is
	// built from it while the world is being constructed.
	w.sp238Registration = base
	sp238WorldFrom(t, base, func(r *sp238Registration, accounts state.AccountsAdapter) {
		w.scope = r.ctx.admission.scope
		w.decision = qualA38Split(r.ctx.intentBody)[10]
		w.id = qualScopedHash("DECISION", w.scope, r.ctx.issuer, []byte("decision-1"))
		w.outer = qualScopedHash("VERSION", w.scope, nil, r.ctx.admission.body)
		// The scope's current pointer and the genesis plane record.
		sp238Put(t, accounts, append([]byte(scopedAdmissionPrefix+"current@"), qualScopedHash("SCOPE", w.scope)...), qualRecordFrame(w.scope, w.outer))
		sp238Put(t, accounts, []byte(genesisPlaneKey), append(append([]byte("NORMAL"), make([]byte, 8)...), make([]byte, 32)...))
		if seed != nil {
			seed(w, accounts)
		}
	}, func(r *sp238Registration) []byte {
		raw := w.certificate
		if raw == nil {
			raw = func(w *sp238Withdrawal) []byte {
				return w.signed(w.request(), "withdrawal", 0, 950, 1040, r.keys["REGISTER_TOKEN_ADMISSION"], 0, 2, 4)
			}
		}
		return []byte(fmt.Sprintf("%s@%s@%s@%s@%s@%s", AdmissionWithdrawalFunctionName, hex.EncodeToString(r.ctx.scopeOwner),
			hex.EncodeToString(r.ctx.programme), hex.EncodeToString(r.ctx.issuer), hex.EncodeToString([]byte("decision-1")), hex.EncodeToString(raw(w))))
	})
	return w
}

// arm installs the ingress and registers the withdrawal operation on the
// world's candidate, as a node under the factory switch has it.
func (w *sp238Withdrawal) arm(gas uint64) {
	w.t.Helper()
	ingress := w.install()
	operation, err := ingress.WithdrawalOperation(gas, 100)
	require.NoError(w.t, err)
	w.w.candidate.operations = &leaseOperations{run: map[string]LeaseOperation{AdmissionWithdrawalFunctionName: operation}}
}

func (w *sp238Withdrawal) withdrawn() []byte {
	return w.system(append([]byte(scopedAdmissionPrefix+"withdrawn@"), w.id...))
}

func TestQualSP238AdmissionWithdrawalFromItsTransaction(t *testing.T) {
	w := sp238WithdrawalNew(t, 0, nil, nil)
	w.arm(4000000)
	require.Empty(t, w.withdrawn())
	count, _ := w.budget()
	code, err := w.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	require.Equal(t, w.decision, w.withdrawn(), "the permanent tombstone holds the exact decision")
	after, _ := w.budget()
	// The withdrawal record is written into room the decision's admission
	// reserved (owner decisions 106, 114 item 7, 117): the budget record's
	// count does not move (before the correction: count+1). This world PLANTS
	// its decision, so no room was reserved for it here - a planted-world
	// effect, not a product state.
	require.Equal(t, count, after)
	require.Equal(t, "OPEN", w.status(), "the intent record itself is not touched by a withdrawal")
	require.Empty(t, w.w.results(), "a withdrawal sends nothing")

	// The exact withdrawal again: accepted, nothing more written.
	code, err = w.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	again, _ := w.budget()
	require.Equal(t, after, again)

	// After it, a registration under that decision is refused (SP2-31).
	blocked := sp238RegistrationNew(t, 1000, func(r *sp238Registration, accounts state.AccountsAdapter) {
		id := qualScopedHash("DECISION", r.ctx.admission.scope, r.ctx.issuer, []byte("decision-1"))
		sp238Put(t, accounts, append([]byte(scopedAdmissionPrefix+"withdrawn@"), id...), qualA38Split(r.ctx.intentBody)[10])
	})
	blocked.install()
	code, _ = blocked.run()
	require.NotEqual(t, vmcommon.Ok, code)
	require.Zero(t, blocked.count())
}

func TestQualSP238AdmissionWithdrawalRefusalsThroughTheProcessor(t *testing.T) {
	admission := func(w *sp238Withdrawal) []stded.PrivateKey { return w.keys["REGISTER_TOKEN_ADMISSION"] }
	cases := map[string]struct {
		value       int64
		certificate func(w *sp238Withdrawal) []byte
		seed        func(w *sp238Withdrawal, accounts state.AccountsAdapter)
		arrange     func(w *sp238Withdrawal)
	}{
		"two signatures of five": {certificate: func(w *sp238Withdrawal) []byte {
			return w.signed(w.request(), "withdrawal", 0, 950, 1040, admission(w), 0, 2)
		}},
		"signed by the independent roster": {certificate: func(w *sp238Withdrawal) []byte {
			return w.signed(w.request(), "withdrawal", 0, 950, 1040, w.keys["REGISTER_TOKEN"], 0, 2, 4)
		}},
		"a certificate of another kind": {certificate: func(w *sp238Withdrawal) []byte {
			return w.signed(w.request(), "admission", 0, 950, 1040, admission(w), 0, 2, 4)
		}},
		"a certificate for another set version": {certificate: func(w *sp238Withdrawal) []byte {
			return w.signed(w.request(), "withdrawal", 1, 950, 1040, admission(w), 0, 2, 4)
		}},
		"a certificate of another decision": {certificate: func(w *sp238Withdrawal) []byte {
			r := w.request()
			other := qualScopedHash("DECISION", w.scope, w.ctx.issuer, []byte("decision-2"))
			r.subject, r.action = other, other
			return w.signed(r, "withdrawal", 0, 950, 1040, admission(w), 0, 2, 4)
		}},
		"a certificate of another issuer": {certificate: func(w *sp238Withdrawal) []byte {
			r := w.request()
			r.owner = make([]byte, 32)
			return w.signed(r, "withdrawal", 0, 950, 1040, admission(w), 0, 2, 4)
		}},
		"a certificate not yet valid at the block": {certificate: func(w *sp238Withdrawal) []byte {
			return w.signed(w.request(), "withdrawal", 0, 1001, 1090, admission(w), 0, 2, 4)
		}},
		"a certificate expired at the block": {certificate: func(w *sp238Withdrawal) []byte {
			return w.signed(w.request(), "withdrawal", 0, 900, 999, admission(w), 0, 2, 4)
		}},
		"a certificate valid for longer than the bound": {certificate: func(w *sp238Withdrawal) []byte {
			return w.signed(w.request(), "withdrawal", 0, 950, 1051, admission(w), 0, 2, 4)
		}},
		"a certificate that is no frame": {certificate: func(*sp238Withdrawal) []byte { return []byte("certificate") }},
		"the decision is not stored": {seed: func(w *sp238Withdrawal, accounts state.AccountsAdapter) {
			sp238Put(t, accounts, append([]byte(scopedAdmissionPrefix+"decision@"), w.id...), nil)
		}},
		"no admission head in the state": {seed: func(w *sp238Withdrawal, accounts state.AccountsAdapter) {
			sp238Put(t, accounts, append([]byte(scopedAdmissionPrefix+"current@"), qualScopedHash("SCOPE", w.scope, []byte("REGISTER_TOKEN_ADMISSION"))...), nil)
		}},
		"malformed admission purpose pointer in the state": {seed: func(w *sp238Withdrawal, accounts state.AccountsAdapter) {
			sp238Put(t, accounts, append([]byte(scopedAdmissionPrefix+"current@"), qualScopedHash("SCOPE", w.scope, []byte("REGISTER_TOKEN_ADMISSION"))...), []byte("malformed"))
		}},
		"no plane record": {seed: func(_ *sp238Withdrawal, accounts state.AccountsAdapter) {
			sp238Put(t, accounts, []byte(genesisPlaneKey), nil)
		}},
		"a plane that is not the genesis NORMAL form": {seed: func(_ *sp238Withdrawal, accounts state.AccountsAdapter) {
			sp238Put(t, accounts, []byte(genesisPlaneKey), append(append([]byte("FAILSF"), make([]byte, 8)...), make([]byte, 32)...))
		}},
		"attached value": {value: 1},
		"the node's member bound is below a set's five members": {arrange: func(w *sp238Withdrawal) { w.w.candidate.ingress.args.MaxMembers = 4 }},
		"the node has no deployment identity":                   {arrange: func(w *sp238Withdrawal) { w.domain = "" }},
		"the node's domain is another network's":                {arrange: func(w *sp238Withdrawal) { w.domain = "another-domain" }},
		"the node's admission role is not the head's": {arrange: func(w *sp238Withdrawal) {
			w.w.candidate.ingress.args.AdmissionRole = []byte("another role")
		}},
	}
	for label, c := range cases {
		w := sp238WithdrawalNew(t, c.value, c.certificate, c.seed)
		w.arm(4000000)
		if c.arrange != nil {
			c.arrange(w)
		}
		count, size := w.budget()
		code, runErr := w.run()
		assert.NoError(t, runErr, label)
		assert.Equal(t, vmcommon.UserError, code, label)
		require.Empty(t, w.withdrawn(), label)
		afterCount, afterSize := w.budget()
		require.Equal(t, count, afterCount, label)
		require.Equal(t, size, afterSize, label)
	}

	// More gas than the call has; a node without the operation.
	w := sp238WithdrawalNew(t, 0, nil, nil)
	w.arm(1 << 40)
	code, _ := w.run()
	require.NotEqual(t, vmcommon.Ok, code)
	require.Empty(t, w.withdrawn())
	w = sp238WithdrawalNew(t, 0, nil, nil)
	w.install()
	code, err := w.run()
	require.ErrorIs(t, err, process.ErrTransactionNotExecutable)
	require.Equal(t, vmcommon.UserError, code)
	require.Empty(t, w.withdrawn())

	// Construction of the operation.
	ingress := w.w.candidate.ingress
	for label, build := range map[string]func() (LeaseOperation, error){
		"no price":          func() (LeaseOperation, error) { return ingress.WithdrawalOperation(0, 100) },
		"no validity bound": func() (LeaseOperation, error) { return ingress.WithdrawalOperation(1, 0) },
		"no ingress":        func() (LeaseOperation, error) { return (*RegistrationIngress)(nil).WithdrawalOperation(1, 100) },
	} {
		operation, buildErr := build()
		require.ErrorIs(t, buildErr, ErrRegistrationIngress, label)
		require.Nil(t, operation, label)
	}
}

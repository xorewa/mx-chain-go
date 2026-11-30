package drwa

import (
	stded "crypto/ed25519"
	"math/big"
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
)

// SP2-17 cases of Lane H's independent models for this lane's consumers
// (evidence/sp2_17_models_h_20261130: L6 the admission withdrawal, model
// SHA-256 2e9ad026ae01d7fc…; L7 the cancellation of an unused intent, model
// c75e90b3cdc65c87…), with the disposition each model gives, through the real
// processor on the withdrawal test's seeded world.

// signedRotated is the world's signed for a set that names a predecessor:
// the signing digest is taken over the set as the product's view of it has
// it (scopedSetOfBody: its predecessor's hash and version), which signed,
// for a set without a predecessor, leaves empty.
func (w *sp238Withdrawal) signedRotated(r scopedAuthorityRequest, kind string, previous registrationApprovalAuthority, version, notBefore, until uint64,
	keys []stded.PrivateKey, signers ...uint64) []byte {
	set := w.ctx.admission
	source := &qualSP227Source{}
	source.v.current = map[string]scopedAuthoritySet{scopedIPAA: {id: set.setID, hash: set.bodyHash, version: version,
		predecessor: previous.bodyHash, predecessorVersion: version - 1}}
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

// L6 W3 and L7 C3 - an authority-rotation straddle: a certificate of the
// admission set at version n (the world's 0), presented after the set rotated to n+1, is an
// ordinary denial and changes nothing; the control, a certificate of the
// rotated set at n+1 in the same rotated state, is accepted - so the refusal
// is the stale version's.
func TestQualSP238SP217ACertificateOfTheAdmissionSetBeforeItsRotationIsRefused(t *testing.T) {
	type operation struct {
		name     string
		world    func(certificate func(w *sp238Withdrawal) []byte, seed func(w *sp238Withdrawal, accounts state.AccountsAdapter)) *sp238Withdrawal
		request  func(w *sp238Withdrawal) scopedAuthorityRequest
		kind     string
		accepted func(w *sp238Withdrawal) bool
	}
	for _, op := range []operation{
		{"the admission withdrawal", func(c func(w *sp238Withdrawal) []byte, s func(w *sp238Withdrawal, accounts state.AccountsAdapter)) *sp238Withdrawal {
			w := sp238WithdrawalNew(t, 0, c, s)
			w.arm(4000000)
			return w
		}, (*sp238Withdrawal).request, "withdrawal", func(w *sp238Withdrawal) bool { return len(w.withdrawn()) != 0 }},
		{"the cancellation of an unused intent", func(c func(w *sp238Withdrawal) []byte, s func(w *sp238Withdrawal, accounts state.AccountsAdapter)) *sp238Withdrawal {
			w := sp238CancellationNew(t, 0, c, s)
			w.armCancellation(3000000)
			return w
		}, (*sp238Withdrawal).cancellationRequest, "cancellation", func(w *sp238Withdrawal) bool { return w.status() == "CANCELLED" }},
	} {
		for _, version := range []uint64{0, 1} {
			label := op.name + map[uint64]string{0: ": the certificate of version 0, after the rotation to 1", 1: ": the control, the certificate of version 1"}[version]
			var previous registrationApprovalAuthority
			w := op.world(func(w *sp238Withdrawal) []byte {
				if version == 1 {
					return w.signedRotated(op.request(w), op.kind, previous, 1, 950, 1040, w.keys["REGISTER_TOKEN_ADMISSION"], 0, 2, 4)
				}
				return w.signed(op.request(w), op.kind, 0, 950, 1040, w.keys["REGISTER_TOKEN_ADMISSION"], 0, 2, 4)
			}, func(w *sp238Withdrawal, accounts state.AccountsAdapter) {
				previous = w.ctx.admission
				next := sp238RotateAdmission(t, w.ctx, accounts)
				if version == 1 {
					// The certificate names the set as it is now.
					w.ctx.admission = next
				}
			})
			before, budget := w.stored(), w.system([]byte(scopedAdmissionPrefix+"budget"))
			code, err := w.run()
			require.NoError(t, err, label)
			if version == 1 {
				require.Equal(t, vmcommon.Ok, code, label)
				require.True(t, op.accepted(w), label)
				continue
			}
			require.Equal(t, vmcommon.UserError, code, label)
			require.False(t, op.accepted(w), label)
			require.Equal(t, before, w.stored(), "%s: the intent unchanged", label)
			require.Equal(t, budget, w.system([]byte(scopedAdmissionPrefix+"budget")), "%s: nothing charged", label)
		}
	}
}

// L7 C2 - the cancellation of an identifier for which the node holds no
// intent is an ordinary denial and writes nothing (enforced at
// registrationWithdrawalIngress.go, the stored intent nil).
func TestQualSP238SP217TheCancellationOfAnAbsentIntentIsRefused(t *testing.T) {
	w := sp238CancellationNew(t, 0, nil, func(w *sp238Withdrawal, accounts state.AccountsAdapter) {
		sp238Put(t, accounts, append([]byte(registrationIntentPrefix), w.ctx.intentID...), nil)
	})
	w.armCancellation(3000000)
	require.Empty(t, w.stored())
	count, size := w.budget()
	code, err := w.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.UserError, code)
	require.Empty(t, w.stored(), "no intent is created")
	afterCount, afterSize := w.budget()
	require.Equal(t, count, afterCount)
	require.Equal(t, size, afterSize)
}

// L7 N2, LANE H'S READING (labelled as a reading, not a clause's words) of
// Part A L2189-2190: "Ordinary expiry only makes an OPEN intent unusable for
// registration; it does not mutate the immutable record". An OPEN intent
// whose expiry is before the block is still OPEN, so the cancellation, which
// requires OPEN (L2179), applies to it. MEASURED: it is cancelled; the record
// keeps its immutable body.
func TestQualSP238SP217AnExpiredButOpenIntentIsCancelled(t *testing.T) {
	w := sp238CancellationNew(t, 0, nil, func(w *sp238Withdrawal, accounts state.AccountsAdapter) {
		sp238Reintent(t, w.sp238Registration, accounts, func(intent [][]byte) { intent[15] = qualA38U64(999) })
	})
	w.armCancellation(3000000)
	require.Equal(t, "OPEN", w.status())
	code, err := w.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	require.Equal(t, qualRecordFrame(w.ctx.intentBody, []byte("CANCELLED"), nil), w.stored())
}

// The canonical cancellation/registration race in one block (Part A
// L2184-2186: "Define its ... canonical cancellation/registration races";
// L6262: "both canonical orderings"). MEASURED, both orderings of one
// miniblock through the real preprocessor: the first of the two in the
// miniblock's order decides; the second is an ordinary denial that changes
// nothing; the miniblock is processed without a processing error and the
// ordinary transaction after them executes. Cancel first: CANCELLED, no
// token. Register first: CONSUMED, one token. This measures the product's
// answer; whether it is the definition the clause asks for is not settled
// here.
func TestQualSP238SP217ACancellationAndARegistrationOfOneIntentInOneBlock(t *testing.T) {
	for _, cancelFirst := range []bool{true, false} {
		label := map[bool]string{true: "cancellation then registration", false: "registration then cancellation"}[cancelFirst]
		b := lanetBlockBuildSeeded(t, func(b *lanetBlock) {
			r, bw, w := b.r, b.bw, b.bw.w
			c := &sp238Withdrawal{sp238Registration: r, scope: r.ctx.admission.scope}
			cancellation := []byte(IntentCancellationFunctionName + "@" + hexEncode(r.ctx.intentID) + "@" +
				hexEncode(c.signed(c.cancellationRequest(), "cancellation", 0, 950, 1040, r.keys["REGISTER_TOKEN_ADMISSION"], 0, 2, 4)))
			if cancelFirst {
				tx, receipt, hash := bw.sign(cancellation, big.NewInt(0), 60000000, 0, false)
				b.entries = append(b.entries, lanetBlockEntry{"1 cancellation", tx, receipt, hash})
				tx, receipt, hash = bw.sign(lanetRegistrationData(r, nil), big.NewInt(1000), 60000000, 1, false)
				b.entries = append(b.entries, lanetBlockEntry{"2 registration", tx, receipt, hash})
				return
			}
			b.entries = append(b.entries, lanetBlockEntry{"1 registration", w.tx, w.receipt, w.hash})
			tx, receipt, hash := bw.sign(cancellation, big.NewInt(0), 60000000, 1, false)
			b.entries = append(b.entries, lanetBlockEntry{"2 cancellation", tx, receipt, hash})
		}, nil, func(r *sp238Registration, accounts state.AccountsAdapter) {
			sp238Put(t, accounts, []byte(genesisPlaneKey), append(append([]byte("NORMAL"), make([]byte, 8)...), make([]byte, 32)...))
		}, func(r *sp238Registration) {
			operation, err := r.w.candidate.ingress.IntentCancellationOperation(3000000, 100)
			require.NoError(t, err)
			r.w.candidate.operations = &leaseOperations{run: map[string]LeaseOperation{IntentCancellationFunctionName: operation}}
		})
		result := b.run(t, 1)
		lanetBlockLog(t, label, result)
		require.Empty(t, result.Err, label)
		require.False(t, result.IsDRWA, label)
		require.Equal(t, 2, result.Index, "%s: the whole miniblock", label)
		require.Equal(t, "successor (transferOwnership executed)", result.AAAOwner, label)
		if cancelFirst {
			require.Equal(t, "CANCELLED", result.IntentStatus, label)
			require.Zero(t, result.RegistryCount, label)
			continue
		}
		require.Equal(t, "CONSUMED", result.IntentStatus, label)
		require.Equal(t, uint64(1), result.RegistryCount, label)
	}
}

package drwa

import (
	"bytes"
	stded "crypto/ed25519"
	"encoding/binary"
	"fmt"
	"math/big"
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
)

// SP2-17 cases of Lane H's independent models for this lane's consumers
// (evidence/sp2_17_models_h_20261130: L1 DRWARegisterToken, model SHA-256
// 298e286c11f1cc63…; L2 DRWARegisterBootstrapIntent, model 19e1ed25442e7c75…),
// with the disposition each model gives (every one: an ordinary denial),
// through the real processor. Where a case can be built so that only the
// condition under test differs from an accepted call, the accepted call is
// run as the control.

// sp238RotateSet plants, for the purpose's current head of the world's scope,
// a successor of the set: the same identifier, members and threshold, the
// next version, its predecessor the set by version and hash
// (owner decision 64), with its version record chained to the set's. The
// set's own version record stays. It returns the successor.
func sp238RotateSet(t *testing.T, old registrationApprovalAuthority, purpose string, accounts state.AccountsAdapter) registrationApprovalAuthority {
	t.Helper()
	fields := qualA38Split(old.body)
	version := binary.BigEndian.Uint64(fields[2])
	fields[2], fields[7], fields[8] = qualA38U64(version+1), qualA38U64(version), bytes.Clone(old.bodyHash)
	next := old
	next.body = qualRecordFrame(fields...)
	next.version = fields[2]
	next.bodyHash = qualA38Hash(qualRecordFrame([]byte("DRWA/AUTHORITY_SET_VERSION_HASH/candidate1"), next.body))
	oldVersion := qualScopedHash("VERSION", old.scope, nil, old.body)
	nextVersion := qualScopedHash("VERSION", old.scope, oldVersion, next.body)
	key := func(kind string, id []byte) []byte { return append([]byte(scopedAdmissionPrefix+kind+"@"), id...) }
	sp238Put(t, accounts, key("version", nextVersion), qualRecordFrame(old.scope, oldVersion, next.body))
	sp238Put(t, accounts, key("current", qualScopedHash("SCOPE", old.scope, []byte(purpose))), qualRecordFrame(old.scope, nextVersion))
	return next
}

// sp238RotateAdmission is sp238RotateSet for the world's admission set.
func sp238RotateAdmission(t *testing.T, ctx *registrationApprovalContext, accounts state.AccountsAdapter) registrationApprovalAuthority {
	t.Helper()
	return sp238RotateSet(t, ctx.admission, "REGISTER_TOKEN_ADMISSION", accounts)
}

// sp238ProposePA changes the Program Administration set the world's intent
// proposes (its body's fields, by change), with its hash derived again, in
// the intent's two lists and in the world's context; the OPEN intent is
// planted again under its new identity (sp238Reintent).
func sp238ProposePA(t *testing.T, r *sp238Registration, accounts state.AccountsAdapter, change func(fields [][]byte)) {
	t.Helper()
	fields := qualA38Split(r.ctx.pa.body)
	change(fields)
	r.ctx.pa.body = qualRecordFrame(fields...)
	r.ctx.pa.bodyHash = qualA38Hash(qualRecordFrame([]byte("DRWA/AUTHORITY_SET_VERSION_HASH/candidate1"), r.ctx.pa.body))
	sp238Reintent(t, r, accounts, func(intent [][]byte) {
		bodies, hashes := qualA38Split(intent[11]), qualA38Split(intent[12])
		bodies[1], hashes[1] = r.ctx.pa.body, r.ctx.pa.bodyHash
		intent[11], intent[12] = qualRecordFrame(bodies...), qualRecordFrame(hashes...)
	})
}

// sp238ReplaceMember replaces member 1 of a set body's member list (not one
// of the signers 0, 2 and 4 of the world's certificates) by key.
func sp238ReplaceMember(key []byte) func(fields [][]byte) {
	return func(fields [][]byte) {
		members := qualA38Split(fields[5])
		members[1] = bytes.Clone(key)
		fields[5] = qualRecordFrame(members...)
	}
}

// sp238FreshMember is an Ed25519 public key of no set of the world.
func sp238FreshMember() []byte {
	return stded.NewKeyFromSeed(bytes.Repeat([]byte{0x77}, stded.SeedSize)).Public().(stded.PublicKey)
}

// sp238IntentProofsBound is the world's intentProofs with the possession
// proof's dependency naming the proposed Program Administration set as the
// world's context now has it (its hash, field 5 of the dependency).
func (r *sp238Registration) intentProofsBound(notBefore, notAfter uint64) []byte {
	intent := qualA38Split(r.ctx.intentBody)
	commitment := qualA38Hash(qualRecordFrame(intent[10], intent[12]))
	rebind := func(literal string) [][]byte {
		fields := qualA38Split(qualA126Bytes(r.t, literal))
		fields[5], fields[6], fields[7], fields[8] = r.ctx.issuer, r.ctx.intentID, r.ctx.intentHash, commitment
		fields[10], fields[11] = qualA38U64(notBefore), qualA38U64(notAfter)
		return fields
	}
	a, p := rebind(qualStep1AdmissionM), rebind(qualStep1PAM)
	dependency := qualA38Split(p[9])
	dependency[4], dependency[5] = r.ctx.pa.bodyHash, r.ctx.intentHash
	p[9] = qualRecordFrame(dependency...)
	return qualRecordFrame(qualA38Envelope(qualRecordFrame(a...), r.keys["REGISTER_TOKEN_ADMISSION"], 0, 2, 4),
		qualA38Envelope(qualRecordFrame(p...), r.keys["PROGRAM_ADMINISTRATION"], 0, 2, 4),
		qualA38Envelope(qualA126Message(r.t, r.ctx, notBefore, notAfter), r.keys["REGISTER_TOKEN"], 0, 2, 4))
}

// sp238Redecide replaces the world's stored admission decision by change
// (its six fields) and makes the intent embed it (sp238Reintent).
func sp238Redecide(t *testing.T, r *sp238Registration, accounts state.AccountsAdapter, change func(decision [][]byte)) {
	t.Helper()
	intent := qualA38Split(r.ctx.intentBody)
	decision := qualA38Split(intent[10])
	change(decision)
	scope := decision[0]
	sp238Put(t, accounts, append([]byte(scopedAdmissionPrefix+"decision@"), qualScopedHash("DECISION", scope, r.ctx.issuer, decision[2])...),
		qualRecordFrame(decision...))
	sp238Reintent(t, r, accounts, func(intent [][]byte) { intent[10] = qualRecordFrame(decision...) })
}

// L2 - the bootstrap intent. Each case: an ordinary denial, nothing stored
// under the intent's identifier (or the stored record unchanged), the budget
// unchanged.
func TestQualSP238SP217BootstrapIntentRefusals(t *testing.T) {
	type world = sp238Registration
	// The intent transaction finds no record unless a case plants one.
	unplant := func(r *world, accounts state.AccountsAdapter) {
		sp238Put(t, accounts, append([]byte(registrationIntentPrefix), r.ctx.intentID...), nil)
	}
	bound := func(r *world) { r.bundle = r.intentProofsBound(950, 1040) }
	admissionMember := func(r *world) []byte { return qualA38Split(qualA38Split(r.ctx.admission.body)[5])[0] }
	independentMember := func(r *world) []byte { return qualA38Split(qualA38Split(r.ctx.independent.body)[5])[0] }

	// Control of the PA cases: a proposed set whose member 1 is a fresh key,
	// with the possession proof bound to it, is admitted.
	control := sp238IntentNew(t, 0, func(r *world, accounts state.AccountsAdapter) {
		sp238ProposePA(t, r, accounts, sp238ReplaceMember(sp238FreshMember()))
		unplant(r, accounts)
		bound(r)
	})
	control.install()
	code, err := control.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code, "control: a proposed set of fresh keys")
	require.Equal(t, "OPEN", control.status())

	cases := map[string]func(r *world, accounts state.AccountsAdapter){
		// I4: the admission decision present but expired at the block (1000).
		"I4 an admission decision expired before the block": func(r *world, accounts state.AccountsAdapter) {
			sp238Redecide(t, r, accounts, func(d [][]byte) { d[5] = qualA38U64(999) })
			unplant(r, accounts)
		},
		// I4: the scope's admission set rotated after the decision; the intent
		// and its admission proof name the superseded version. NOT ISOLATED by
		// a control: the admission proof is a fixed vector naming version 0, so
		// no accepted proof of the successor is built here; the refusal is
		// measured, its cause not separated from the proof's.
		"I4 an admission under a superseded set version": func(r *world, accounts state.AccountsAdapter) {
			sp238RotateAdmission(t, r.ctx, accounts)
		},
		// I8: a well-formed decision of another scope (another scope owner,
		// the same programme), stored there with its standing record. NOT
		// ISOLATED by a control: that scope has no installed sets, so the
		// refusal is measured, not separated from their absence.
		"I8 a decision of another scope": func(r *world, accounts state.AccountsAdapter) {
			other := qualRecordFrame(r.ctx.network, bytes.Repeat([]byte{4}, 32), r.ctx.programme)
			sp238Put(t, accounts, append([]byte(scopedAdmissionPrefix+"standing@"), qualScopedHash("STANDING", other, r.ctx.issuer)...), make([]byte, 8))
			sp238Redecide(t, r, accounts, func(d [][]byte) { d[0] = other })
			unplant(r, accounts)
		},
		// I9: a proposed set whose threshold breaks the rule (1 of 5).
		"I9 a proposed set of threshold 1 of 5": func(r *world, accounts state.AccountsAdapter) {
			sp238ProposePA(t, r, accounts, func(f [][]byte) { f[4] = qualA38U64(1) })
			unplant(r, accounts)
			bound(r)
		},
		// I9: a proposed set under the admission set's role.
		"I9 a proposed set under the admission role": func(r *world, accounts state.AccountsAdapter) {
			sp238ProposePA(t, r, accounts, func(f [][]byte) {
				scope := qualA38Split(f[6])
				scope[0] = bytes.Clone(r.ctx.admission.role)
				f[6] = qualRecordFrame(scope...)
			})
			unplant(r, accounts)
			bound(r)
		},
		// I10 (entry 101, case 2): the proposed set shares a key with the
		// certifying admission set; the control differs only in that key.
		"I10 a proposed set sharing a key with the admission set": func(r *world, accounts state.AccountsAdapter) {
			sp238ProposePA(t, r, accounts, sp238ReplaceMember(admissionMember(r)))
			unplant(r, accounts)
			bound(r)
		},
		// The same rule against the independent set.
		"a proposed set sharing a key with the independent set": func(r *world, accounts state.AccountsAdapter) {
			sp238ProposePA(t, r, accounts, sp238ReplaceMember(independentMember(r)))
			unplant(r, accounts)
			bound(r)
		},
		// I13: the intent already CONSUMED, submitted again.
		"I13 a consumed intent submitted again": func(r *world, accounts state.AccountsAdapter) {
			sp238Put(t, accounts, append([]byte(registrationIntentPrefix), r.ctx.intentID...),
				qualRecordFrame(r.ctx.intentBody, []byte("CONSUMED"), []byte("TOKEN-abcdef")))
		},
		// I13: another body stored OPEN under the submitted intent's identifier.
		"I13 another body under the intent's identifier": func(r *world, accounts state.AccountsAdapter) {
			other := qualA38Split(r.ctx.intentBody)
			other[13] = []byte("preserve-and-close")
			if bytes.Equal(qualA38Split(r.ctx.intentBody)[13], other[13]) {
				other[13] = []byte("burn-and-retire")
			}
			sp238Put(t, accounts, append([]byte(registrationIntentPrefix), r.ctx.intentID...),
				qualRecordFrame(qualRecordFrame(other...), []byte("OPEN"), nil))
		},
	}
	for label, seed := range cases {
		r := sp238IntentNew(t, 0, seed)
		r.install()
		before := r.stored()
		budget := r.system([]byte(scopedAdmissionPrefix + "budget"))
		code, err := r.run()
		require.NoError(t, err, label)
		require.Equal(t, vmcommon.UserError, code, label)
		require.Equal(t, before, r.stored(), "%s: the intent's record unchanged", label)
		require.Equal(t, budget, r.system([]byte(scopedAdmissionPrefix+"budget")), "%s: nothing charged", label)
	}
}

// L1 - the registration. Each case: an ordinary denial, no token, the intent
// still OPEN.
func TestQualSP238SP217RegistrationRefusals(t *testing.T) {
	type world = sp238Registration
	admissionMember := func(r *world) []byte { return qualA38Split(qualA38Split(r.ctx.admission.body)[5])[0] }
	creation := func(index int, value []byte) func(r *world, accounts state.AccountsAdapter) {
		return func(r *world, _ state.AccountsAdapter) {
			fields := qualA38Split(r.creation)
			require.NotEqual(t, fields[index], value)
			fields[index] = value
			r.creation = qualRecordFrame(fields...)
			sp238Resign(t, r)
		}
	}
	accepted := func(label string, seed func(r *world, accounts state.AccountsAdapter)) {
		r := sp238RegistrationNew(t, 1000, seed)
		r.install()
		code, err := r.run()
		require.NoError(t, err, label)
		require.Equal(t, vmcommon.Ok, code, label)
		require.Equal(t, uint64(1), r.count(), label)
		require.Equal(t, "CONSUMED", r.status(), label)
	}
	// Controls: the certificates signed again for the unchanged body; the
	// rotated independent set with a certificate of its new version; a
	// proposed set of fresh keys.
	accepted("control: the certificates signed again", func(r *world, _ state.AccountsAdapter) { sp238Resign(t, r) })
	accepted("control: the independent set rotated, its certificate of version 1", func(r *world, accounts state.AccountsAdapter) {
		r.ctx.independent = sp238RotateSet(t, r.ctx.independent, "REGISTER_TOKEN", accounts)
		sp238Resign(t, r)
	})
	accepted("control: a proposed set of fresh keys", func(r *world, accounts state.AccountsAdapter) {
		sp238ProposePA(t, r, accounts, sp238ReplaceMember(sp238FreshMember()))
		sp238Resign(t, r)
	})

	cases := map[string]func(r *world, accounts state.AccountsAdapter){
		// R3: the creation body differs from the intent in one committed fact.
		"R3 another family":   creation(1, []byte("SemiFungibleESDT")),
		"R3 another name":     creation(3, []byte("AnotherName")),
		"R3 another ticker":   creation(4, []byte("OTHER")),
		"R3 another decimals": creation(5, binary.BigEndian.AppendUint32(nil, 7)),
		// R5: the intent-bound admission decision expired at the block.
		"R5 an admission decision expired before the block": func(r *world, accounts state.AccountsAdapter) {
			sp238Redecide(t, r, accounts, func(d [][]byte) { d[5] = qualA38U64(999) })
			sp238Resign(t, r)
		},
		// R5: the admission lineage rotated after the intent (Part A L6263: an
		// OPEN intent bound to version N cannot register after the lineage is
		// effectively N+1); the certificates name the current set.
		"R5 the admission lineage rotated after the intent": func(r *world, accounts state.AccountsAdapter) {
			r.ctx.admission = sp238RotateAdmission(t, r.ctx, accounts)
			sp238Resign(t, r)
		},
		// R9: the independent set rotated; the independent approval is of the
		// version before (an old permit). The control above differs only in
		// the certificate's version.
		"R9 the independent approval of the set before its rotation": func(r *world, accounts state.AccountsAdapter) {
			sp238RotateSet(t, r.ctx.independent, "REGISTER_TOKEN", accounts)
		},
		// R10: separation and threshold at registration, on an OPEN intent
		// that proposes the sets (planted; the intent ingress refuses them).
		"R10 a proposed set sharing a key with the admission set": func(r *world, accounts state.AccountsAdapter) {
			sp238ProposePA(t, r, accounts, sp238ReplaceMember(admissionMember(r)))
			sp238Resign(t, r)
		},
		"R10 a proposed set of threshold 1 of 5": func(r *world, accounts state.AccountsAdapter) {
			sp238ProposePA(t, r, accounts, func(f [][]byte) { f[4] = qualA38U64(1) })
			sp238Resign(t, r)
		},
	}
	for label, seed := range cases {
		r := sp238RegistrationNew(t, 1000, seed)
		r.install()
		before := r.count()
		code, err := r.run()
		require.NoError(t, err, label)
		require.Equal(t, vmcommon.UserError, code, label)
		require.Equal(t, before, r.count(), "%s: no token", label)
		require.Equal(t, "OPEN", r.status(), "%s: the intent stays OPEN", label)
	}
}

// L1 R11 - the token cap THROUGH THE INGRESS (Part A L2211-2213: rejected
// before token creation when ever_regulated_count has reached
// max_ever_regulated_tokens), reached honestly: one miniblock of three
// registrations of three OPEN intents of the issuer, on a node whose cap is
// 2 (the world's registry configuration). The first two register (the count
// reaches the cap), the third is an ordinary denial: its intent stays OPEN,
// the count stays 2, the miniblock is processed without a processing error
// and the ordinary transaction after it executes.
func TestQualSP238SP217TheThirdRegistrationOnANodeWhoseCapIsTwoIsRefused(t *testing.T) {
	var intents [][]byte
	b := lanetBlockBuildSeeded(t, func(b *lanetBlock) {
		r, bw, w := b.r, b.bw, b.bw.w
		intents = append(intents, bytes.Clone(r.ctx.intentID))
		b.entries = append(b.entries, lanetBlockEntry{"1 registration of the first intent", w.tx, w.receipt, w.hash})
		for n := 2; n <= 3; n++ {
			// Another OPEN intent of the same issuer under the same decision:
			// another intent nonce, so another identifier; its certificates.
			sp238Reintent(t, r, w.store, func(intent [][]byte) { intent[3] = qualA38U64(uint64(1000 + n)) })
			sp238Resign(t, r)
			intents = append(intents, bytes.Clone(r.ctx.intentID))
			tx, receipt, hash := bw.sign(lanetRegistrationData(r, nil), big.NewInt(1000), 60000000, uint64(n-1), false)
			b.entries = append(b.entries, lanetBlockEntry{fmt.Sprintf("%d registration of intent %d", n, n), tx, receipt, hash})
		}
	}, nil, nil)
	result := b.run(t, 1)
	lanetBlockLog(t, "three registrations, cap 2", result)
	require.Empty(t, result.Err)
	require.False(t, result.IsDRWA)
	require.Equal(t, 3, result.Index, "the whole miniblock")
	require.Equal(t, "successor (transferOwnership executed)", result.AAAOwner)
	require.Equal(t, uint64(2), result.RegistryCount, "the count reached the cap and no more")
	status := func(id []byte) string {
		fields := qualA38Split(b.r.system(append([]byte(registrationIntentPrefix), id...)))
		return string(fields[1])
	}
	require.Equal(t, "CONSUMED", status(intents[0]))
	require.Equal(t, "CONSUMED", status(intents[1]))
	require.Equal(t, "OPEN", status(intents[2]), "the refused registration leaves its intent OPEN")
}

package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// SP2-38: the bootstrap intent's two verifiers and the effects owner's reads,
// each called directly with the one thing wrong that its guard names.

func TestQualSP238IntentVerifierAnswersItsPurposeForItsCallerOnly(t *testing.T) {
	r := sp238IntentNew(t, 0, nil)
	records, err := newRegistrationRecords(r.w.store, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096)
	require.NoError(t, err)
	ctx := r.ctx
	v := &registrationIntentVerifier{records: records, caller: ctx.issuer}
	require.False(t, v.IsInterfaceNil())
	require.True(t, (*registrationIntentVerifier)(nil).IsInterfaceNil())
	verify := func(v *registrationIntentVerifier, purpose string, id, hash, body, creation, proof []byte) error {
		return v.VerifyRegistration(purpose, id, hash, body, creation, proof, 1000, 1)
	}
	require.NoError(t, verify(v, "BOOTSTRAP_INTENT", ctx.intentID, ctx.intentHash, ctx.intentBody, nil, []byte("proof")))
	contract := append(make([]byte, 8), bytes.Repeat([]byte{5}, 24)...)
	for label, run := range map[string]func() error{
		"no verifier": func() error {
			return verify(nil, "BOOTSTRAP_INTENT", ctx.intentID, ctx.intentHash, ctx.intentBody, nil, []byte("proof"))
		},
		"another purpose": func() error {
			return verify(v, "REGISTER_TOKEN", ctx.intentID, ctx.intentHash, ctx.intentBody, nil, []byte("proof"))
		},
		"a creation digest": func() error {
			return verify(v, "BOOTSTRAP_INTENT", ctx.intentID, ctx.intentHash, ctx.intentBody, []byte("digest"), []byte("proof"))
		},
		"no proof": func() error {
			return verify(v, "BOOTSTRAP_INTENT", ctx.intentID, ctx.intentHash, ctx.intentBody, nil, nil)
		},
		"a body that is no frame": func() error {
			return verify(v, "BOOTSTRAP_INTENT", ctx.intentID, ctx.intentHash, []byte("intent"), nil, []byte("proof"))
		},
		"another digest": func() error {
			return verify(v, "BOOTSTRAP_INTENT", ctx.intentID, ctx.intentID, ctx.intentBody, nil, []byte("proof"))
		},
		"another identifier": func() error {
			return verify(v, "BOOTSTRAP_INTENT", ctx.intentHash, ctx.intentHash, ctx.intentBody, nil, []byte("proof"))
		},
		"another caller": func() error {
			other := &registrationIntentVerifier{records: records, caller: bytes.Repeat([]byte{3}, 32)}
			return verify(other, "BOOTSTRAP_INTENT", ctx.intentID, ctx.intentHash, ctx.intentBody, nil, []byte("proof"))
		},
		"a contract as the caller of its own intent": func() error {
			intent := qualA38Split(ctx.intentBody)
			intent[1] = contract
			body := qualRecordFrame(intent...)
			hash := qualA38Hash(qualRecordFrame([]byte("DRWA/BOOTSTRAP_INTENT_PAYLOAD/v1"), body))
			id := qualA38Hash(qualRecordFrame([]byte("DRWA/BOOTSTRAP_INTENT/v1"), ctx.network, contract, ctx.programme, intent[3], hash))
			other := &registrationIntentVerifier{records: records, caller: contract}
			return verify(other, "BOOTSTRAP_INTENT", id, hash, body, nil, []byte("proof"))
		},
	} {
		require.Error(t, run(), label)
	}

	// The provider of the three proofs' bindings.
	p := &registrationProofProvider{id: ctx.intentID, digest: ctx.intentHash, owner: []byte("owner"), admissionRole: []byte("admission"),
		independentRole: []byte("independent"), admissionLineage: []byte("lineage-a"), independentLineage: []byte("lineage-i")}
	require.False(t, p.IsInterfaceNil())
	require.True(t, (*registrationProofProvider)(nil).IsInterfaceNil())
	binding := func(purpose, role, lineage string) bootstrapProofBinding {
		b := bootstrapProofBinding{purpose: []byte(purpose), role: []byte(role), owner: []byte("owner"), message: []byte("message"),
			notBefore: 900, notAfter: 1100, signerIndices: []uint64{0, 2}}
		if lineage != "" {
			b.lineage = []byte(lineage)
		}
		return b
	}
	valid := binding("BOOTSTRAP_INTENT_ADMISSION", "admission", "lineage-a")
	require.NoError(t, p.VerifyBootstrapBinding(valid, ctx.intentID, ctx.intentHash, 1000, 1))
	require.NoError(t, p.VerifyBootstrapBinding(binding("BOOTSTRAP_INTENT_PA_POSSESSION", "Program Administration Authority", ""), ctx.intentID, ctx.intentHash, 1000, 1))
	require.NoError(t, p.VerifyBootstrapBinding(binding("BOOTSTRAP_INTENT", "independent", "lineage-i"), ctx.intentID, ctx.intentHash, 900, 1))
	require.NoError(t, p.VerifyBootstrapBinding(valid, ctx.intentID, ctx.intentHash, 1100, 1), "the window's last instant")
	change := func(f func(b *bootstrapProofBinding)) bootstrapProofBinding {
		b := valid
		f(&b)
		return b
	}
	for label, run := range map[string]func() error{
		"no provider": func() error {
			return (*registrationProofProvider)(nil).VerifyBootstrapBinding(valid, ctx.intentID, ctx.intentHash, 1000, 1)
		},
		"another intent": func() error { return p.VerifyBootstrapBinding(valid, ctx.intentHash, ctx.intentHash, 1000, 1) },
		"another digest": func() error { return p.VerifyBootstrapBinding(valid, ctx.intentID, ctx.intentID, 1000, 1) },
		"another owner": func() error {
			return p.VerifyBootstrapBinding(change(func(b *bootstrapProofBinding) { b.owner = []byte("other") }), ctx.intentID, ctx.intentHash, 1000, 1)
		},
		"no message": func() error {
			return p.VerifyBootstrapBinding(change(func(b *bootstrapProofBinding) { b.message = nil }), ctx.intentID, ctx.intentHash, 1000, 1)
		},
		"no signer": func() error {
			return p.VerifyBootstrapBinding(change(func(b *bootstrapProofBinding) { b.signerIndices = nil }), ctx.intentID, ctx.intentHash, 1000, 1)
		},
		"before the window": func() error { return p.VerifyBootstrapBinding(valid, ctx.intentID, ctx.intentHash, 899, 1) },
		"after the window":  func() error { return p.VerifyBootstrapBinding(valid, ctx.intentID, ctx.intentHash, 1101, 1) },
		"an unknown purpose": func() error {
			return p.VerifyBootstrapBinding(change(func(b *bootstrapProofBinding) { b.purpose = []byte("REGISTER_TOKEN") }), ctx.intentID, ctx.intentHash, 1000, 1)
		},
		"the role of another purpose": func() error {
			return p.VerifyBootstrapBinding(change(func(b *bootstrapProofBinding) { b.role = []byte("independent") }), ctx.intentID, ctx.intentHash, 1000, 1)
		},
		"another lineage": func() error {
			return p.VerifyBootstrapBinding(change(func(b *bootstrapProofBinding) { b.lineage = []byte("lineage-i") }), ctx.intentID, ctx.intentHash, 1000, 1)
		},
		"a lineage on the possession proof": func() error {
			return p.VerifyBootstrapBinding(binding("BOOTSTRAP_INTENT_PA_POSSESSION", "Program Administration Authority", "lineage-a"), ctx.intentID, ctx.intentHash, 1000, 1)
		},
	} {
		require.ErrorIs(t, run(), errInvalidRegistrationRecord, label)
	}
}

func TestQualSP238EffectsOwnerReadsRefuseWhatTheyCannotReadExactly(t *testing.T) {
	failure := errors.New("selected store fault")
	r := sp238RegistrationNew(t, 1000, nil)
	r.install()
	_, effects := r.compose()
	require.NoError(t, InstallMetachainCarrierNames(r.w.builtIns))
	code, err := r.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	records, err := newRegistrationRecords(r.w.store, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096)
	require.NoError(t, err)
	intent, err := records.intent(r.ctx.intentID)
	require.NoError(t, err)
	token := intent.tokenID
	_, withheld, err := effects.Withheld(token)
	require.NoError(t, err)
	require.NotEmpty(t, withheld)

	// No token, a token this node withheld nothing for.
	for label, id := range map[string][]byte{"no token": nil, "no valid token": []byte("token"), "an unknown token": []byte("OTHER-abcdef")} {
		_, _, err = effects.Withheld(id)
		require.ErrorIs(t, err, ErrRegistrationEffects, label)
		_, err = effects.MemberAcknowledged(id)
		require.ErrorIs(t, err, ErrRegistrationEffects, label)
		if label != "an unknown token" {
			require.ErrorIs(t, effects.Withhold(r.w.store, id, 0, nil), ErrRegistrationEffects, label)
		}
	}
	// A second record for the same token is refused.
	require.ErrorIs(t, effects.Withhold(r.w.store, token, 0, nil), ErrRegistrationEffects)

	// A store fault at each read and load of the three reads.
	for n := 1; n <= 3; n++ {
		for _, load := range []bool{false, true} {
			f, restore := sp238Faulted(r.w.store.qualNativeStore, failure)
			if load {
				f.failLoad = n
			} else {
				f.failRead = n
			}
			_, _, readErr := effects.Withheld(token)
			f.reads, f.loads = 0, 0
			_, ackErr := effects.MemberAcknowledged(token)
			f.reads, f.loads = 0, 0
			holdErr := effects.Withhold(r.w.store, []byte("NEXT-abcdef"), 1, nil)
			restore()
			if n == 1 {
				// The first read and the first load are each operation's own.
				require.ErrorIs(t, readErr, failure, "fault %d load %v", n, load)
				require.ErrorIs(t, ackErr, failure, "fault %d load %v", n, load)
				require.ErrorIs(t, holdErr, failure, "fault %d load %v", n, load)
			}
			// A later fault reaches the funding owner's read (the member's
			// acknowledgement) or nothing; whatever it reaches, it is not
			// read as an answer.
			if ackErr == nil && readErr == nil {
				continue
			}
		}
	}

	// A record that is not the owner's form.
	key, err := effects.key(token)
	require.NoError(t, err)
	for label, record := range map[string][]byte{
		"no frame":                      []byte("record"),
		"an ordinal of seven bytes":     qualRecordFrame(make([]byte, 7)),
		"an item that is no frame":      qualRecordFrame(make([]byte, 8), []byte("item")),
		"an item with a short index":    qualRecordFrame(make([]byte, 8), qualRecordFrame([]byte("d"), []byte{0, 0, 1}, []byte("v"), []byte("g"), []byte{0}, []byte("data"))),
		"an item with a long call type": qualRecordFrame(make([]byte, 8), qualRecordFrame([]byte("d"), make([]byte, 4), []byte("v"), []byte("g"), []byte{0, 0}, []byte("data"))),
	} {
		sp238Put(t, r.w.store, key, record)
		_, _, err = effects.Withheld(token)
		require.ErrorIs(t, err, ErrRegistrationEffects, label)
		_, err = effects.MemberAcknowledged(token)
		require.ErrorIs(t, err, ErrRegistrationEffects, label)
	}

	// The carrier names' entries on the metachain take a gas schedule and
	// execute nothing.
	name := &metachainCarrierName{}
	name.SetNewGasConfig(nil)
	name.SetNewGasConfig(&vmcommon.GasCost{})
	require.True(t, name.IsActive())
	require.False(t, name.IsInterfaceNil())
	_, err = name.ProcessBuiltinFunction(nil, nil, nil)
	require.ErrorIs(t, err, ErrCarrierNotExecutableOnMetachain)
}

func TestQualSP238AppliedLegAndOwnedWithdrawalGuards(t *testing.T) {
	// The applied-leg item of a shard: only for an effect identifier of the
	// hasher's size, on a node with a deployment domain, and only when the
	// shard holds the item.
	w := sp238DriversNew(t)
	function := w.shards[0].function
	unknown := qualA38Hash([]byte("an effect this shard never applied"))
	for label, run := range map[string]func() error{
		"no function":             func() error { _, _, e := (*AdminEffectFunction)(nil).AppliedLeg(unknown); return e },
		"a short effect":          func() error { _, _, e := function.AppliedLeg(unknown[:31]); return e },
		"no effect":               func() error { _, _, e := function.AppliedLeg(nil); return e },
		"an effect never applied": func() error { _, _, e := function.AppliedLeg(unknown); return e },
	} {
		require.ErrorIs(t, run(), ErrInvalidAdminEffect, label)
	}
	domain := w.shards[0].domain
	w.shards[0].domain = nil
	_, _, err := function.AppliedLeg(unknown)
	require.ErrorIs(t, err, ErrInvalidAdminEffect, "a node without a deployment domain")
	// A domain so near the record bound that the leg's or the item's
	// preimage no longer fits a record: no key is derived, for every length
	// up to the bound (the leg's preimage is the shorter of the two).
	for length := 3900; length <= 4096; length++ {
		w.shards[0].domain = bytes.Repeat([]byte{'d'}, length)
		_, _, err = function.AppliedLeg(unknown)
		require.ErrorIs(t, err, ErrInvalidAdminEffect, "a domain of %d bytes", length)
	}
	w.shards[0].domain = domain
	// A fault of the shard's store while the item is read is not "no item".
	failure := errors.New("selected store fault")
	for _, load := range []bool{true, false} {
		f, restore := sp238Faulted(w.shards[0].store, failure)
		if load {
			f.failLoad = 1
		} else {
			f.failRead = 1
		}
		_, _, err = function.AppliedLeg(unknown)
		restore()
		require.ErrorIs(t, err, failure, "load %v", load)
		require.ErrorIs(t, err, ErrInvalidAdminEffect)
	}

	// The owned withdrawal needs the operation it runs in.
	var records *scopedAdmissionRecords
	outcome, err := records.withdrawAuthorizedOwned(nil, nil, scopedAdmissionDecision{}, nil, scopedWithdrawalAuthority{})
	require.ErrorIs(t, err, errScopedAdmission)
	require.Equal(t, admissionWithdrawalRefused, outcome)

	// The effects owner's key: a token identifier that does not fit a record.
	r := sp238RegistrationNew(t, 1000, nil)
	small, err := NewRegistrationEffectsOwner(ArgsRegistrationEffects{Accounts: r.w.store, Marshaller: &marshal.GogoProtoMarshalizer{},
		Hasher: blake2b.NewBlake2b(), Block: &sp238Clock{r}, Funding: sp238FundingOver(t, r), Gas: func() uint64 { return 0 }, Shards: 3,
		Limits: RegistrationResourceLimits{Records: 1000, RetainedBytes: 1 << 20, NewRecordsPerEpoch: 100}, RecordBytes: 8})
	if err == nil {
		_, err = small.key([]byte("TOKEN-abcdef"))
	}
	require.Error(t, err)
}

func sp238FundingOver(t *testing.T, r *sp238Registration) *CarrierFunding {
	t.Helper()
	funding, err := NewCarrierFunding(ArgsCarrierFunding{Accounts: r.w.store, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: blake2b.NewBlake2b(),
		Block: &sp238Clock{r}, Prices: &sp238Prices{}, Limits: RegistrationResourceLimits{Records: 1000, RetainedBytes: 1 << 20, NewRecordsPerEpoch: 100},
		RecordBytes: 4096})
	require.NoError(t, err)
	return funding
}

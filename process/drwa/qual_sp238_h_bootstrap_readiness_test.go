package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"
)

// The bootstrap readiness phase of a registered token has one definition.
// Every field is framed here independently from the definition's wording;
// the phase records accept the transition, and it is the one the intent
// owner's own predicate requires.
func TestQualSP238BootstrapReadinessTransitionDefinition(t *testing.T) {
	w := sp238VerifierNew(t)
	c := w.x.codec
	token, manager := []byte("TOKEN-abcdef"), bytes.Repeat([]byte{0x22}, 32)
	intent, err := c.codec.decodeIntentRecord(w.x.id, qualRecordFrame(w.ctx.intentBody, []byte("CONSUMED"), token))
	require.NoError(t, err)
	bodies, err := newAuthorityBodyCodec(c.source, authorityBodyBounds{c.bounds.bytes, c.bounds.fieldBytes, c.bounds.roleBytes, c.bounds.maxMembers})
	require.NoError(t, err)

	tr, err := bootstrapReadinessTransition(c.codec, bodies, token, intent, manager, 3)
	require.NoError(t, err)
	h := qualA38Hash
	require.Equal(t, w.x.id, tr.action)
	require.Equal(t, w.x.digest, tr.digest)
	require.Equal(t, token, tr.token)
	require.EqualValues(t, 1, tr.version)
	require.Equal(t, []uint32{0, 1, 2}, tr.shards)
	require.Equal(t, h(qualRecordFrame([]byte{0, 0, 0, 0}, []byte{0, 0, 0, 1}, []byte{0, 0, 0, 2})), tr.requiredSet)
	require.Equal(t, h(qualRecordFrame(qualRecordFrame(token, w.x.id, []byte("BootstrapDeny")), intent.body.requestedTokenFamily,
		intent.body.creationProfile, manager, []byte{1})), tr.target)
	require.Equal(t, "BOOTSTRAP_READINESS", string(tr.context.family))
	require.Equal(t, "TYPE_PROFILE_READINESS", string(tr.context.phase))
	require.Equal(t, qualRecordFrame(w.ctx.network, token, w.x.id, w.x.digest, []byte("CONSUMED")), tr.context.lineage)
	require.Equal(t, h(qualRecordFrame(token, w.x.id, w.x.digest, w.ctx.intentBody, manager)), tr.context.predecessor,
		"the hash of the association record registration writes")

	// The dependency hash: SP2-26's commitment over the intent's proposed
	// sets, each as {"authority:" + role, id, version, hash}. The fixture's
	// intent proposes two sets (its admission set and its PA set).
	references, err := bootstrapAuthorityReferences(bodies, intent.body)
	require.NoError(t, err)
	require.Len(t, references, 2)
	fixture := []*registrationApprovalAuthority{&w.ctx.admission, &w.ctx.pa}
	for i, r := range references {
		require.Equal(t, append([]byte("authority:"), fixture[i].role...), r.Kind)
		require.Equal(t, fixture[i].setID, r.ID)
		require.Equal(t, fixture[i].version, r.Version)
		require.Equal(t, fixture[i].bodyHash, r.Hash)
	}
	commitment, err := LocalDependencyCommitment(blake2b.NewBlake2b(), references)
	require.NoError(t, err)
	// The authority/profile dependency commitment (owner decision 76): that
	// commitment with the intent's three profile values as the intent holds
	// them, framed here.
	require.NotEmpty(t, intent.body.creationProfile)
	require.NotEmpty(t, intent.body.publicSchemaProfile)
	require.NotEmpty(t, intent.body.networkProfile)
	require.Equal(t, qualA38Hash(qualRecordFrame([]byte("DRWA/BOOTSTRAP_DEPENDENCIES/experimental1"), commitment, intent.body.creationProfile,
		intent.body.publicSchemaProfile, intent.body.networkProfile)), tr.dependencies)
	require.Equal(t, sp238BootstrapDependencies(t, w), tr.dependencies)

	// The phase records accept it, and the intent owner's predicate holds.
	f := w.x.state
	records, err := newConvergenceRecords(f.store, f.boundary, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096, 3, &qualConvergenceHost{})
	require.NoError(t, err)
	_, _, err = records.encode(tr)
	require.NoError(t, err)
	owner := &RegistrationIntentOwner{id: w.x.id, digest: w.x.digest, shards: 3}
	require.True(t, owner.matchesBootstrapReadiness(tr))
	require.False(t, (&RegistrationIntentOwner{id: w.x.id, digest: w.x.digest, shards: 2}).matchesBootstrapReadiness(tr))

	// Another token, manager or shard count gives another phase.
	other, err := bootstrapReadinessTransition(c.codec, bodies, []byte("OTHER-abcdef"), intent, manager, 3)
	require.NoError(t, err)
	require.NotEqual(t, tr.target, other.target)
	require.NotEqual(t, tr.context.predecessor, other.context.predecessor)
	other, err = bootstrapReadinessTransition(c.codec, bodies, token, intent, bytes.Repeat([]byte{0x23}, 32), 3)
	require.NoError(t, err)
	require.NotEqual(t, tr.target, other.target)
	other, err = bootstrapReadinessTransition(c.codec, bodies, token, intent, manager, 2)
	require.NoError(t, err)
	require.NotEqual(t, tr.requiredSet, other.requiredSet)

	// Refusals: nothing to build from, no shard, an intent whose digest is
	// not its body's, a proposed body that is not the hash the intent lists.
	for label, build := range map[string]func() error{
		"no records": func() error { _, e := bootstrapReadinessTransition(nil, bodies, token, intent, manager, 3); return e },
		"no intent":  func() error { _, e := bootstrapReadinessTransition(c.codec, bodies, token, nil, manager, 3); return e },
		"no shard": func() error {
			_, e := bootstrapReadinessTransition(c.codec, bodies, token, intent, manager, 0)
			return e
		},
		"no body codec": func() error {
			_, e := bootstrapReadinessTransition(c.codec, nil, token, intent, manager, 3)
			return e
		},
		"another digest": func() error {
			altered := *intent
			altered.digest = h([]byte("other"))
			_, e := bootstrapReadinessTransition(c.codec, bodies, token, &altered, manager, 3)
			return e
		},
		"a proposed body with another hash": func() error {
			altered := *intent
			altered.body.proposedProgramAuthoritySetHashes = [][]byte{h([]byte("x")), intent.body.proposedProgramAuthoritySetHashes[1]}
			_, e := bootstrapAuthorityReferences(bodies, altered.body)
			return e
		},
		// Inputs that do not fit a record of the node (bound here: 4,096).
		"a token over the record bound": func() error {
			_, e := bootstrapReadinessTransition(c.codec, bodies, make([]byte, 5000), intent, manager, 3)
			return e
		},
		"a manager over the record bound": func() error {
			_, e := bootstrapReadinessTransition(c.codec, bodies, token, intent, make([]byte, 5000), 3)
			return e
		},
		"intent bytes over the record bound": func() error {
			altered := *intent
			altered.encoded = make([]byte, 5000)
			_, e := bootstrapReadinessTransition(c.codec, bodies, token, &altered, manager, 3)
			return e
		},
		"more shards than a record lists": func() error {
			_, e := bootstrapReadinessTransition(c.codec, bodies, token, intent, manager, 2000)
			return e
		},
		"no proposed set": func() error {
			altered := *intent
			altered.body.proposedProgramAuthoritySetBodies, altered.body.proposedProgramAuthoritySetHashes = nil, nil
			_, e := bootstrapAuthorityReferences(bodies, altered.body)
			return e
		},
	} {
		require.Error(t, build(), label)
	}
}

// The metachain's owner of the bootstrap family admits exactly the one phase
// of a token its state holds as registered, and no other: each field of the
// binding altered in turn, an unregistered token, an intent not consumed, an
// association of another manager, another family or phase.
func TestQualSP238BootstrapFamilyOwnerAdmitsOnlyTheRegisteredTokensPhase(t *testing.T) {
	w := sp238VerifierNew(t)
	c := w.x.codec
	store := w.x.state.store
	token, manager := []byte("TOKEN-abcdef"), bytes.Repeat([]byte{0x22}, 32)
	intentKey := append([]byte(registrationIntentPrefix), w.x.id...)
	associationKey := append([]byte(registrationAssociationPrefix), token...)
	association := qualRecordFrame(token, w.x.id, w.x.digest, w.ctx.intentBody, manager)
	qualRecordPut(t, store, intentKey, qualRecordFrame(w.ctx.intentBody, []byte("CONSUMED"), token))
	qualRecordPut(t, store, associationKey, association)

	args := ArgsBootstrapReadinessOrigin{Accounts: store, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: blake2b.NewBlake2b(),
		RecordBytes: 4096, FieldBytes: c.bounds.fieldBytes, RoleBytes: c.bounds.roleBytes, MaxMembers: c.bounds.maxMembers, Shards: 3}
	origin, err := NewBootstrapReadinessOrigin(args)
	require.NoError(t, err)
	require.False(t, origin.IsInterfaceNil())
	require.True(t, (*BootstrapReadinessOrigin)(nil).IsInterfaceNil())

	h := qualA38Hash
	good := func() ConvergenceBinding {
		return ConvergenceBinding{Family: []byte("BOOTSTRAP_READINESS"), Action: w.x.id, Digest: w.x.digest, Phase: []byte("TYPE_PROFILE_READINESS"),
			Token: token, Version: 1,
			Target:       h(qualRecordFrame(qualRecordFrame(token, w.x.id, []byte("BootstrapDeny")), []byte(sp238Family(t, w)), sp238Profile(t, w), manager, []byte{1})),
			Dependencies: sp238BootstrapDependencies(t, w), RequiredSet: h(qualRecordFrame([]byte{0, 0, 0, 0}, []byte{0, 0, 0, 1}, []byte{0, 0, 0, 2})),
			Shards: []uint32{0, 1, 2}, Lineage: qualRecordFrame(w.ctx.network, token, w.x.id, w.x.digest, []byte("CONSUMED")), Predecessor: h(association)}
	}
	root, journal := qualSP224State(t, store)
	require.NoError(t, origin.VerifyTransition(good()))
	for label, change := range map[string]func(*ConvergenceBinding){
		"another family":       func(b *ConvergenceBinding) { b.Family = []byte(ConvergenceFamilySetup) },
		"another phase":        func(b *ConvergenceBinding) { b.Phase = []byte("SETUP_READY_ACK") },
		"another action":       func(b *ConvergenceBinding) { b.Action = h([]byte("x")) },
		"another digest":       func(b *ConvergenceBinding) { b.Digest = h([]byte("x")) },
		"another token":        func(b *ConvergenceBinding) { b.Token = []byte("OTHER-abcdef") },
		"version 2":            func(b *ConvergenceBinding) { b.Version = 2 },
		"another target":       func(b *ConvergenceBinding) { b.Target = h([]byte("x")) },
		"another dependencies": func(b *ConvergenceBinding) { b.Dependencies = h([]byte("x")) },
		"another required set": func(b *ConvergenceBinding) { b.RequiredSet = h([]byte("x")) },
		"two shards":           func(b *ConvergenceBinding) { b.Shards = []uint32{0, 1} },
		"another shard":        func(b *ConvergenceBinding) { b.Shards = []uint32{0, 1, 3} },
		"another lineage":      func(b *ConvergenceBinding) { b.Lineage = []byte("x") },
		"another predecessor":  func(b *ConvergenceBinding) { b.Predecessor = h([]byte("x")) },
	} {
		b := good()
		change(&b)
		require.ErrorIs(t, origin.VerifyTransition(b), ErrBootstrapReadiness, label)
	}
	after, afterJournal := qualSP224State(t, store)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)

	// The node's state decides.
	for label, plant := range map[string]func(){
		"the intent is OPEN": func() { qualRecordPut(t, store, intentKey, qualRecordFrame(w.ctx.intentBody, []byte("OPEN"), nil)) },
		"no association":     func() { qualRecordPut(t, store, associationKey, nil) },
		"the association names another manager": func() {
			qualRecordPut(t, store, associationKey, qualRecordFrame(token, w.x.id, w.x.digest, w.ctx.intentBody, bytes.Repeat([]byte{0x23}, 32)))
		},
	} {
		plant()
		require.ErrorIs(t, origin.VerifyTransition(good()), ErrBootstrapReadiness, label)
		qualRecordPut(t, store, intentKey, qualRecordFrame(w.ctx.intentBody, []byte("CONSUMED"), token))
		qualRecordPut(t, store, associationKey, association)
		require.NoError(t, origin.VerifyTransition(good()), label)
	}
	// A node of another shard count has another phase.
	args.Shards = 2
	two, err := NewBootstrapReadinessOrigin(args)
	require.NoError(t, err)
	require.ErrorIs(t, two.VerifyTransition(good()), ErrBootstrapReadiness)

	// Construction.
	for label, change := range map[string]func(*ArgsBootstrapReadinessOrigin){
		"no shard":                        func(a *ArgsBootstrapReadinessOrigin) { a.Shards = 0 },
		"no field bound":                  func(a *ArgsBootstrapReadinessOrigin) { a.FieldBytes = 0 },
		"no role bound":                   func(a *ArgsBootstrapReadinessOrigin) { a.RoleBytes = 0 },
		"no member bound":                 func(a *ArgsBootstrapReadinessOrigin) { a.MaxMembers = 0 },
		"no store":                        func(a *ArgsBootstrapReadinessOrigin) { a.Accounts = nil },
		"no record bound":                 func(a *ArgsBootstrapReadinessOrigin) { a.RecordBytes = 0 },
		"bounds that do not fit a record": func(a *ArgsBootstrapReadinessOrigin) { a.FieldBytes = 8192 },
	} {
		bad := args
		bad.Shards = 3
		change(&bad)
		o, buildErr := NewBootstrapReadinessOrigin(bad)
		require.ErrorIs(t, buildErr, ErrBootstrapReadiness, label)
		require.Nil(t, o, label)
	}
}

func sp238Family(t *testing.T, w *sp238Verifier) string {
	t.Helper()
	return string(qualA38Split(w.ctx.intentBody)[4])
}

func sp238Profile(t *testing.T, w *sp238Verifier) []byte {
	t.Helper()
	return qualA38Split(w.ctx.intentBody)[5]
}

// sp238BootstrapDependencies frames the dependency hash from its definition:
// the tag, then the frames of the intent's two proposed sets in the order of
// their framed identities.
func sp238BootstrapDependencies(t *testing.T, w *sp238Verifier) []byte {
	t.Helper()
	var keys, frames [][]byte
	for _, set := range []*registrationApprovalAuthority{&w.ctx.admission, &w.ctx.pa} {
		kind := append([]byte("authority:"), set.role...)
		keys = append(keys, qualRecordFrame(kind, set.setID, set.version))
		frames = append(frames, qualRecordFrame(kind, set.setID, set.version, set.bodyHash))
	}
	if bytes.Compare(keys[0], keys[1]) > 0 {
		frames[0], frames[1] = frames[1], frames[0]
	}
	authorities := qualA38Hash(qualRecordFrame([]byte("DRWA/DEPENDENCY_COMMITMENT/experimental1"), frames[0], frames[1]))
	// Owner decision 76: with the intent's three profile values, as the
	// intent holds them (fields 5, 9 and 14 of its body).
	intent := qualA38Split(w.ctx.intentBody)
	return qualA38Hash(qualRecordFrame([]byte("DRWA/BOOTSTRAP_DEPENDENCIES/experimental1"), authorities, intent[5], intent[9], intent[14]))
}

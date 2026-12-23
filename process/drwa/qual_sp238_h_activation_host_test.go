package drwa

import (
	"bytes"
	stded "crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
)

// sp238Activation is a registered token waiting for activation, in Lane E's
// verifier world: the intent CONSUMED with the token, Activation BootstrapDeny,
// the genesis plane record, the admission and independent heads of the scope
// in the node's state, the Program Administration set in the intent.
type sp238Activation struct {
	t       *testing.T
	w       *sp238Verifier
	token   []byte
	ceb     *sp238CEB
	classes []config.DRWAActionClass
	limits  scopedAuthorityLimits
	// The admission set's predecessor, when the test gave it one.
	predecessorVersion uint64
	predecessor        []byte
	// namedVersion, when set, is the set version the admission certificate
	// names instead of the set's own.
	namedVersion []byte
	// synthetic is the node's explicit classification (owner decision 61).
	synthetic bool
	// installedKey is the key of the token's installation record.
	installedKey []byte
}

// sp238Signed is what a certificate signs, for the test to alter before
// signing.
type sp238Signed struct {
	domain, scope, token, intentID, commitment, genesisHash []byte
	notBefore, until                                        uint64
}

func sp238ActivationNew(t *testing.T, change func(*cebBody)) *sp238Activation {
	t.Helper()
	w := sp238VerifierNew(t)
	a := &sp238Activation{t: t, w: w, token: []byte("TOKEN-abcdef"), classes: sp238TestClasses(),
		limits: scopedAuthorityLimits{members: 16, proofs: 4, bytes: 4096, lifetime: 100}}
	intent, err := w.x.codec.codec.decodeBody(w.ctx.intentBody)
	require.NoError(t, err)
	family, err := core.ConvertESDTTypeToUint32(string(intent.requestedTokenFamily))
	require.NoError(t, err)
	a.ceb = sp238NewCEB(t, string(a.token), 1, string(intent.closurePlan), func(b *cebBody) {
		b.tokenType = family
		b.programID = bytes.Clone(intent.programID)
		// The genesis CEB pins exactly the sets installed for the token, each
		// under its role as purpose (the fixture's intent proposes two).
		b.authorities = []cebAuthority{
			{w.ctx.admission.role, w.ctx.admission.setID, binary.BigEndian.Uint64(w.ctx.admission.version), w.ctx.admission.bodyHash},
			{w.ctx.pa.role, w.ctx.pa.setID, binary.BigEndian.Uint64(w.ctx.pa.version), w.ctx.pa.bodyHash}}
		if change != nil {
			change(b)
		}
	})
	store := w.x.state.store
	qualRecordPut(t, store, append([]byte(registrationIntentPrefix), w.x.id...), qualRecordFrame(w.ctx.intentBody, []byte("CONSUMED"), a.token))
	qualRecordPut(t, store, append([]byte(registrationActivationPrefix), a.token...), qualRecordFrame(a.token, w.x.id, []byte("BootstrapDeny")))
	qualRecordPut(t, store, []byte(genesisPlaneKey), append(append([]byte("NORMAL"), make([]byte, 8)...), bytes.Repeat([]byte{9}, 32)...))
	// The intent's programme authority sets installed for the token, in the
	// forms the installation owner writes (Lane E, SP2-38): the token's
	// record {bundle hash, set hashes} and one record per set body.
	a.installedKey = append([]byte(core.ProtectedKeyPrefix+"DRWA@programAuthority@token@"), a.token...)
	qualRecordPut(t, store, a.installedKey, a.installation(&w.ctx.admission, &w.ctx.pa))
	for _, set := range []*registrationApprovalAuthority{&w.ctx.admission, &w.ctx.pa} {
		qualRecordPut(t, store, append([]byte(core.ProtectedKeyPrefix+"DRWA@programAuthority@set@"), set.bodyHash...), set.body)
	}
	return a
}

// installation is the token's installation record for a list of sets: the
// bundle hash (the dependency commitment over one reference per set, under
// its role) and the list of the sets' hashes.
func (a *sp238Activation) installation(sets ...*registrationApprovalAuthority) []byte {
	a.t.Helper()
	references := make([]LocalDependencyReference, len(sets))
	hashes := make([][]byte, len(sets))
	for i, set := range sets {
		references[i] = LocalDependencyReference{Kind: append([]byte("authority:"), set.role...), ID: set.setID, Version: set.version, Hash: set.bodyHash}
		hashes[i] = set.bodyHash
	}
	bundle, err := LocalDependencyCommitment(blake2b.NewBlake2b(), references)
	require.NoError(a.t, err)
	return qualRecordFrame(bundle, qualRecordFrame(hashes...))
}

func (a *sp238Activation) host() *activationCallHost {
	a.t.Helper()
	h, err := newActivationCallHost(a.w.x.codec, a.w.x.state.records, a.w.x.state.records.timeSource, sp238SCoordinator(a.t, core.MetachainShardId),
		activationRoles{a.w.ctx.admission.role, a.w.ctx.independent.role}, a.classes, a.limits, a.synthetic)
	require.NoError(a.t, err)
	return h
}

func (a *sp238Activation) signed() sp238Signed {
	return sp238Signed{domain: a.w.ctx.network, scope: a.w.ctx.admission.scope, token: a.token, intentID: a.w.x.id,
		commitment: a.w.x.state.d.commitment, genesisHash: a.ceb.hash, notBefore: 10, until: 90}
}

// certificate frames one slot's certificate. The signed body is framed here
// field by field from its documented layout (the SP2-78 certificate body, the
// scoped check's operation kind), independently of the product's encoder.
func (a *sp238Activation) certificate(slot int, s sp238Signed, signers ...int) []byte {
	a.t.Helper()
	if len(signers) == 0 {
		signers = []int{0, 2, 4}
	}
	set := []*registrationApprovalAuthority{&a.w.ctx.admission, &a.w.ctx.pa, &a.w.ctx.independent}[slot]
	keys := a.w.keys[[]string{"REGISTER_TOKEN_ADMISSION", "PROGRAM_ADMINISTRATION", "REGISTER_TOKEN"}[slot]]
	role := []string{"programme-scoped Issuer/Program Admission Authority", "Program Administration Authority", "Program Recovery Authority"}[slot]
	kindName := []string{"admission", "approval", "approval"}[slot]
	source := []uint32{0, 2, 0}[slot]
	u32 := func(n uint32) []byte { return binary.BigEndian.AppendUint32(nil, n) }
	u64 := func(n uint64) []byte { return binary.BigEndian.AppendUint64(nil, n) }
	meta := u32(0xFFFFFFFF)
	var predecessorVersion uint64
	var predecessor []byte
	version := set.version
	if slot == 0 {
		predecessorVersion, predecessor = a.predecessorVersion, a.predecessor
		if a.namedVersion != nil {
			version = a.namedVersion
		}
	}
	payload := qualA38Hash(qualRecordFrame(s.domain, s.token, s.intentID, s.commitment, s.genesisHash))
	kind := qualRecordFrame(u32(3), u32(1), []byte(kindName), u32(source), nil, meta, meta, s.intentID, s.intentID)
	body := qualRecordFrame([]byte("DRWA/CERTIFICATE_BODY/experimental1"), s.domain, []byte("DRWA/SCOPED_AUTHORITY/experimental1"), u64(1),
		[]byte(role), s.scope, qualRecordFrame(s.token), kind, payload, set.setID, version, set.bodyHash, u64(predecessorVersion), predecessor,
		u64(s.notBefore), u64(s.until), nil)
	digest := qualA38Hash(body)
	indices, signatures := make([][]byte, len(signers)), make([][]byte, len(signers))
	for i, member := range signers {
		indices[i], signatures[i] = u64(uint64(member)), stded.Sign(keys[member], digest)
	}
	return qualRecordFrame(set.setID, set.bodyHash, version, u64(s.notBefore), u64(s.until), qualRecordFrame(indices...), qualRecordFrame(signatures...))
}

func (a *sp238Activation) frame(s sp238Signed) []byte {
	return qualRecordFrame(a.certificate(0, s), a.certificate(1, s), a.certificate(2, s))
}

func (a *sp238Activation) verify(h *activationCallHost, token, intentID, genesis, certificates []byte) (activationGenesis, error) {
	return h.VerifyActivation(a.w.ctx.network, token, intentID, a.w.ctx.intentBody, genesis, certificates, 50, 10)
}

func (a *sp238Activation) refused(label string, h *activationCallHost, token, intentID, genesis, certificates []byte) {
	a.t.Helper()
	root, journal := qualSP224State(a.t, a.w.x.state.store)
	out, err := a.verify(h, token, intentID, genesis, certificates)
	require.Error(a.t, err, label)
	require.Empty(a.t, out.classes, label)
	after, afterJournal := qualSP224State(a.t, a.w.x.state.store)
	require.Equal(a.t, root, after, label)
	require.Equal(a.t, journal, afterJournal, label)
}

// The activation host admits the exact activation: the genesis CEB of the
// token, the three certificates in their slots signed by the sets the node
// reads itself, and returns the counters of the token-subject classes of the
// committed list. It writes nothing.
func TestQualSP238ActivationHostAdmitsTheExactActivation(t *testing.T) {
	a := sp238ActivationNew(t, nil)
	h := a.host()
	require.False(t, h.IsInterfaceNil())
	require.True(t, (*activationCallHost)(nil).IsInterfaceNil())
	root, journal := qualSP224State(t, a.w.x.state.store)
	certificates := a.frame(a.signed())
	out, err := a.verify(h, a.token, a.w.x.id, a.ceb.raw, certificates)
	require.NoError(t, err)
	after, afterJournal := qualSP224State(t, a.w.x.state.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
	require.Equal(t, a.token, out.token)
	require.Equal(t, a.ceb.body.closurePlan, out.closurePlan)
	require.Equal(t, a.w.ctx.programme, a.ceb.body.programID)
	require.Equal(t, h.coordinator.ComputeId(a.ceb.body.supplyOrigin), a.ceb.body.supplyOriginShard)
	intent, err := h.approvals.codec.decodeBody(a.w.ctx.intentBody)
	require.NoError(t, err)
	installed, _, err := h.installedSets(a.token)
	require.NoError(t, err)
	require.Len(t, installed, len(intent.proposedProgramAuthoritySetBodies))
	for i, body := range installed {
		require.Equal(t, intent.proposedProgramAuthoritySetBodies[i], body.raw)
		require.Equal(t, intent.proposedProgramAuthoritySetHashes[i], body.hash)
		require.Equal(t, a.w.ctx.scopeOwner, body.owner)
		require.Equal(t, a.w.ctx.programme, body.programme)
	}
	finalRoot, finalJournal := qualSP224State(t, a.w.x.state.store)
	require.Equal(t, root, finalRoot)
	require.Equal(t, journal, finalJournal)
	require.EqualValues(t, 1, out.epoch)
	subject := qualRecordFrame([]byte{1}, a.token)
	require.Equal(t, []activationActionClass{{subject, []byte("TEST_TOKEN_CLASS_A")}, {subject, []byte("TEST_TOKEN_CLASS_B")}}, out.classes,
		"the token-subject classes only; root and network classes are not a token's")

	// The very same valid fixture is not a CEB for another native shard
	// geometry: no changed call, proof, certificate or state is supplied.
	otherGeometry, err := sharding.NewMultiShardCoordinator(4, core.MetachainShardId)
	require.NoError(t, err)
	require.NotEqual(t, a.ceb.body.supplyOriginShard, otherGeometry.ComputeId(a.ceb.body.supplyOrigin))
	otherHost, err := newActivationCallHost(h.approvals, h.admissions, h.source, otherGeometry, h.roles, h.classes, h.limits, h.synthetic)
	require.NoError(t, err)
	a.refused("the original CEB on another native geometry", otherHost, a.token, a.w.x.id, a.ceb.raw, certificates)
}

// The certificate frame: missing, malformed, one fewer, one more, reordered;
// certificates of another token, intent, genesis CEB, scope, network or
// admission commitment; windows; signers; and a certificate signed by another
// slot's set.
func TestQualSP238ActivationHostRefusesEveryOtherCertificateFrame(t *testing.T) {
	a := sp238ActivationNew(t, nil)
	h := a.host()
	s := a.signed()
	c := [3][]byte{a.certificate(0, s), a.certificate(1, s), a.certificate(2, s)}
	_, err := a.verify(h, a.token, a.w.x.id, a.ceb.raw, qualRecordFrame(c[0], c[1], c[2]))
	require.NoError(t, err)
	other := sp238NewCEB(t, string(a.token), 1, "preserve-and-close", nil)
	with := func(change func(*sp238Signed)) []byte {
		altered := a.signed()
		change(&altered)
		return a.frame(altered)
	}
	split := qualA38Split(c[0])
	for label, frame := range map[string][]byte{
		"no frame":                            nil,
		"bytes that are no frame":             {0xff, 0xff},
		"an empty frame":                      qualRecordFrame(),
		"two certificates":                    qualRecordFrame(c[0], c[1]),
		"four certificates":                   qualRecordFrame(c[0], c[1], c[2], c[2]),
		"slots 1 and 2 exchanged":             qualRecordFrame(c[1], c[0], c[2]),
		"slots 2 and 3 exchanged":             qualRecordFrame(c[0], c[2], c[1]),
		"slots 1 and 3 exchanged":             qualRecordFrame(c[2], c[1], c[0]),
		"the admission certificate thrice":    qualRecordFrame(c[0], c[0], c[0]),
		"an empty slot":                       qualRecordFrame(c[0], nil, c[2]),
		"a certificate of six fields":         qualRecordFrame(qualRecordFrame(split[:6]...), c[1], c[2]),
		"a seven-byte set version":            qualRecordFrame(qualRecordFrame(split[0], split[1], split[2][:7], split[3], split[4], split[5], split[6]), c[1], c[2]),
		"signatures without indices":          qualRecordFrame(qualRecordFrame(split[0], split[1], split[2], split[3], split[4], nil, split[6]), c[1], c[2]),
		"another set hash in the certificate": qualRecordFrame(qualRecordFrame(split[0], qualA38Hash([]byte("x")), split[2], split[3], split[4], split[5], split[6]), c[1], c[2]),
		"another token":                       with(func(s *sp238Signed) { s.token = []byte("OTHER-abcdef") }),
		"another intent":                      with(func(s *sp238Signed) { s.intentID = qualA38Hash([]byte("other intent")) }),
		"another genesis CEB (another plan)":  with(func(s *sp238Signed) { s.genesisHash = other.hash }),
		"another scope": with(func(s *sp238Signed) {
			s.scope = qualRecordFrame(s.domain, bytes.Repeat([]byte{2}, 32), []byte("program"))
		}),
		"another network":                     with(func(s *sp238Signed) { s.domain = []byte("another network") }),
		"another admission commitment":        with(func(s *sp238Signed) { s.commitment = []byte("another commitment") }),
		"expired":                             with(func(s *sp238Signed) { s.notBefore, s.until = 10, 49 }),
		"not yet valid":                       with(func(s *sp238Signed) { s.notBefore, s.until = 51, 90 }),
		"a window over the lifetime bound":    with(func(s *sp238Signed) { s.notBefore, s.until = 0, 101 }),
		"a window that ends before it begins": with(func(s *sp238Signed) { s.notBefore, s.until = 60, 40 }),
		"two signers where three are needed":  qualRecordFrame(a.certificate(0, s, 0, 2), c[1], c[2]),
		"one signer twice":                    qualRecordFrame(a.certificate(0, s, 0, 0, 2), c[1], c[2]),
	} {
		a.refused(label, h, a.token, a.w.x.id, a.ceb.raw, frame)
	}
	// The exact frame for another genesis body, token or intent of the call.
	a.refused("the frame with another genesis CEB", h, a.token, a.w.x.id, other.raw, qualRecordFrame(c[0], c[1], c[2]))
	a.refused("the frame with another intent identifier", h, a.token, qualA38Hash([]byte("other intent")), a.ceb.raw, qualRecordFrame(c[0], c[1], c[2]))
	a.refused("no genesis", h, a.token, a.w.x.id, nil, qualRecordFrame(c[0], c[1], c[2]))
}

// A genesis CEB that does not fit the stored intent, with certificates signed
// over that very CEB: refused on the CEB, not on the signatures.
func TestQualSP238ActivationHostRefusesAGenesisCEBThatIsNotTheIntents(t *testing.T) {
	for label, change := range map[string]func(*cebBody){
		"epoch 2":        func(b *cebBody) { b.epoch = 2 },
		"another token":  func(b *cebBody) { b.token = []byte("OTHER-abcdef") },
		"another family": func(b *cebBody) { b.tokenType++ },
		"an authority set that is not installed": func(b *cebBody) {
			b.authorities = append(b.authorities, cebAuthority{[]byte("X"), []byte("x-set"), 1, qualA38Hash([]byte("not installed"))})
		},
		"one installed set fewer": func(b *cebBody) { b.authorities = b.authorities[:1] },
		"an installed set under another purpose": func(b *cebBody) {
			b.authorities[1].purpose = []byte("PROGRAM_ADMINISTRATION")
		},
		"an installed set under another version":                    func(b *cebBody) { b.authorities[1].version++ },
		"a high-impact CEB: no set of the further role is in state": func(b *cebBody) { b.administrativeTransferTable = []byte("enabled") },
	} {
		a := sp238ActivationNew(t, change)
		a.refused(label, a.host(), a.token, a.w.x.id, a.ceb.raw, a.frame(a.signed()))
	}
	// A high-impact CEB. On a node not classified synthetic it is refused
	// whatever the certificates. On a node classified synthetic it asks for
	// four certificates, and since no set of the further role is in the
	// node's state, three and four both refuse: no positive path exists.
	a := sp238ActivationNew(t, func(b *cebBody) { b.administrativeTransferTable = []byte("enabled") })
	s := a.signed()
	four := qualRecordFrame(a.certificate(0, s), a.certificate(1, s), a.certificate(2, s), a.certificate(2, s))
	a.refused("high impact, not synthetic, four certificates", a.host(), a.token, a.w.x.id, a.ceb.raw, four)
	a.synthetic = true
	a.refused("high impact, synthetic, three certificates", a.host(), a.token, a.w.x.id, a.ceb.raw, a.frame(s))
	a.refused("high impact, synthetic, four certificates", a.host(), a.token, a.w.x.id, a.ceb.raw, four)
	// The classification changes nothing for a CEB without the capability.
	plain := sp238ActivationNew(t, nil)
	plain.synthetic = true
	_, err := plain.verify(plain.host(), plain.token, plain.w.x.id, plain.ceb.raw, plain.frame(plain.signed()))
	require.NoError(t, err)
	a.refused("bytes that are no CEB", a.host(), a.token, a.w.x.id, []byte("genesis"), a.frame(s))
}

// The node's own state decides: the token's activation record, the intent's
// status, the plane record, the two heads, the header time.
func TestQualSP238ActivationHostReadsItsFactsFromTheNode(t *testing.T) {
	plant := func(key, value []byte) func(*sp238Activation) {
		return func(a *sp238Activation) { qualRecordPut(a.t, a.w.x.state.store, key, value) }
	}
	token := []byte("TOKEN-abcdef")
	for label, change := range map[string]func(*sp238Activation){
		"the token is already Active": func(a *sp238Activation) {
			plant(append([]byte(registrationActivationPrefix), token...), qualRecordFrame(token, a.w.x.id, []byte("Active"), qualA38Hash([]byte("c"))))(a)
		},
		"no activation record": plant(append([]byte(registrationActivationPrefix), token...), nil),
		"the activation record of another intent": func(a *sp238Activation) {
			plant(append([]byte(registrationActivationPrefix), token...), qualRecordFrame(token, qualA38Hash([]byte("other")), []byte("BootstrapDeny")))(a)
		},
		"the intent is OPEN": func(a *sp238Activation) {
			plant(append([]byte(registrationIntentPrefix), a.w.x.id...), qualRecordFrame(a.w.ctx.intentBody, []byte("OPEN"), nil))(a)
		},
		"the intent is CANCELLED": func(a *sp238Activation) {
			plant(append([]byte(registrationIntentPrefix), a.w.x.id...), qualRecordFrame(a.w.ctx.intentBody, []byte("CANCELLED"), nil))(a)
		},
		"the intent was consumed by another token": func(a *sp238Activation) {
			plant(append([]byte(registrationIntentPrefix), a.w.x.id...), qualRecordFrame(a.w.ctx.intentBody, []byte("CONSUMED"), []byte("OTHER-abcdef")))(a)
		},
		"no intent record":                 func(a *sp238Activation) { plant(append([]byte(registrationIntentPrefix), a.w.x.id...), nil)(a) },
		"no plane record":                  plant([]byte(genesisPlaneKey), nil),
		"a plane that is not NORMAL":       plant([]byte(genesisPlaneKey), append(append([]byte("FAILSF"), make([]byte, 8)...), bytes.Repeat([]byte{9}, 32)...)),
		"a NORMAL plane with a counter":    plant([]byte(genesisPlaneKey), append(append([]byte("NORMAL"), 0, 0, 0, 0, 0, 0, 0, 1), bytes.Repeat([]byte{9}, 32)...)),
		"a plane record of another length": plant([]byte(genesisPlaneKey), append([]byte("NORMAL"), make([]byte, 8)...)),
		"no admission head": func(a *sp238Activation) {
			f := a.w.x.state
			plant(f.records.key("current", qualScopedHash("SCOPE", f.scope, []byte("REGISTER_TOKEN_ADMISSION"))), nil)(a)
		},
		"no independent head": func(a *sp238Activation) {
			f := a.w.x.state
			plant(f.records.key("current", qualScopedHash("SCOPE", f.scope, []byte("REGISTER_TOKEN"))), nil)(a)
		},
	} {
		a := sp238ActivationNew(t, nil)
		frame := a.frame(a.signed())
		_, err := a.verify(a.host(), a.token, a.w.x.id, a.ceb.raw, frame)
		require.NoError(t, err, label)
		change(a)
		a.refused(label, a.host(), a.token, a.w.x.id, a.ceb.raw, frame)
	}

	a := sp238ActivationNew(t, nil)
	h, frame := a.host(), a.frame(a.signed())
	// Another time or epoch than the evaluated header's.
	_, err := h.VerifyActivation(a.w.ctx.network, a.token, a.w.x.id, a.w.ctx.intentBody, a.ceb.raw, frame, 51, 10)
	require.ErrorIs(t, err, ErrInactiveHeaderTime)
	_, err = h.VerifyActivation(a.w.ctx.network, a.token, a.w.x.id, a.w.ctx.intentBody, a.ceb.raw, frame, 50, 11)
	require.ErrorIs(t, err, ErrInactiveHeaderTime)
	// Another network, an intent body that is none, no certificates, no host.
	_, err = h.VerifyActivation([]byte("another network"), a.token, a.w.x.id, a.w.ctx.intentBody, a.ceb.raw, frame, 50, 10)
	require.ErrorIs(t, err, errActivationRecord)
	_, err = h.VerifyActivation(a.w.ctx.network, a.token, a.w.x.id, []byte("intent"), a.ceb.raw, frame, 50, 10)
	require.Error(t, err)
	_, err = h.VerifyActivation(a.w.ctx.network, a.token, a.w.x.id, a.w.ctx.intentBody, a.ceb.raw, nil, 50, 10)
	require.ErrorIs(t, err, errActivationRecord)
	_, err = (*activationCallHost)(nil).VerifyActivation(a.w.ctx.network, a.token, a.w.x.id, a.w.ctx.intentBody, a.ceb.raw, frame, 50, 10)
	require.ErrorIs(t, err, errActivationRecord)
	// The roles are the node's parameters: with the two exchanged, the heads
	// in state are not of the expected roles.
	exchanged, err := newActivationCallHost(a.w.x.codec, a.w.x.state.records, a.w.x.state.records.timeSource, sp238SCoordinator(t, core.MetachainShardId),
		activationRoles{a.w.ctx.independent.role, a.w.ctx.admission.role}, a.classes, a.limits, false)
	require.NoError(t, err)
	a.refused("roles exchanged", exchanged, a.token, a.w.x.id, a.ceb.raw, frame)
}

// The class list: a list without a token-subject class activates nothing; a
// programme-subject class has no approved subject identity and refuses.
func TestQualSP238ActivationHostClassListAndConstruction(t *testing.T) {
	a := sp238ActivationNew(t, nil)
	frame := a.frame(a.signed())
	a.classes = []config.DRWAActionClass{{Name: "TEST_ROOT_CLASS", SubjectKind: 3}}
	a.refused("no token-subject class", a.host(), a.token, a.w.x.id, a.ceb.raw, frame)
	a.classes = []config.DRWAActionClass{{Name: "TEST_PROGRAMME_CLASS", SubjectKind: 2}, {Name: "TEST_TOKEN_CLASS_A", SubjectKind: 1, TokenAffecting: true}}
	a.refused("a programme-subject class", a.host(), a.token, a.w.x.id, a.ceb.raw, frame)

	codec, records, source := a.w.x.codec, a.w.x.state.records, a.w.x.state.records.timeSource
	roles := activationRoles{a.w.ctx.admission.role, a.w.ctx.independent.role}
	good := sp238TestClasses()
	build := func(c *registrationApprovalCodec, r *scopedAdmissionRecords, s HeaderTimeSource, roles activationRoles,
		classes []config.DRWAActionClass, limits scopedAuthorityLimits) error {
		h, err := newActivationCallHost(c, r, s, sp238SCoordinator(t, core.MetachainShardId), roles, classes, limits, false)
		if err != nil {
			require.Nil(t, h)
		}
		return err
	}
	require.NoError(t, build(codec, records, source, roles, good, a.limits))
	other := qualScopedNew(t).records
	for label, err := range map[string]error{
		"no codec":                  build(nil, records, source, roles, good, a.limits),
		"no admission records":      build(codec, nil, source, roles, good, a.limits),
		"records of another store":  build(codec, other, source, roles, good, a.limits),
		"no time source":            build(codec, records, nil, roles, good, a.limits),
		"no admission role":         build(codec, records, source, activationRoles{nil, roles.independent}, good, a.limits),
		"no independent role":       build(codec, records, source, activationRoles{roles.admission, nil}, good, a.limits),
		"one role for both":         build(codec, records, source, activationRoles{roles.admission, roles.admission}, good, a.limits),
		"no member limit":           build(codec, records, source, roles, good, scopedAuthorityLimits{0, 4, 4096, 100}),
		"a proof limit under four":  build(codec, records, source, roles, good, scopedAuthorityLimits{16, 3, 4096, 100}),
		"no byte limit":             build(codec, records, source, roles, good, scopedAuthorityLimits{16, 4, 0, 100}),
		"no lifetime bound":         build(codec, records, source, roles, good, scopedAuthorityLimits{16, 4, 4096, 0}),
		"no class list":             build(codec, records, source, roles, nil, a.limits),
		"a class list out of order": build(codec, records, source, roles, []config.DRWAActionClass{good[1], good[0]}, a.limits),
	} {
		require.Error(t, err, label)
	}
}

// Owner decision 64 B: a set's version may be any number, zero included, and
// "no predecessor" is the empty predecessor hash alone. The fixture's first
// admission set has version 0 and authorizes (every other test of this file
// runs under it); a certificate that names the neighbouring version is
// refused. Its successor, version 1 with predecessor version 0, authorizes
// with a certificate naming exactly that predecessor, and is refused with
// the first set's certificates, with no predecessor, with another
// predecessor version, with another predecessor hash, and under the
// neighbouring version.
func TestQualSP238ActivationHostFirstSetOfVersionZeroAndItsSuccessor(t *testing.T) {
	a := sp238ActivationNew(t, nil)
	require.Equal(t, make([]byte, 8), a.w.ctx.admission.version, "the first admission set has version 0")
	h := a.host()
	_, err := a.verify(h, a.token, a.w.x.id, a.ceb.raw, a.frame(a.signed()))
	require.NoError(t, err)
	a.namedVersion = binary.BigEndian.AppendUint64(nil, 1)
	a.refused("the first set named as version 1", h, a.token, a.w.x.id, a.ceb.raw, a.frame(a.signed()))
	a.namedVersion = nil

	f := a.w.x.state
	first := a.w.ctx.admission.bodyHash
	firstOuter := qualScopedHash("VERSION", f.scope, nil, a.w.ctx.admission.body)
	fields := qualA38Split(a.w.ctx.admission.body)
	fields[2], fields[7], fields[8] = binary.BigEndian.AppendUint64(nil, 1), make([]byte, 8), first
	body := qualRecordFrame(fields...)
	stale := a.frame(a.signed())
	a.w.ctx.admission.body, a.w.ctx.admission.version = body, fields[2]
	a.w.ctx.admission.bodyHash = qualA38Hash(qualRecordFrame([]byte("DRWA/AUTHORITY_SET_VERSION_HASH/candidate1"), body))
	outer := qualScopedHash("VERSION", f.scope, firstOuter, body)
	qualRecordPut(t, f.store, f.records.key("current", qualScopedHash("SCOPE", f.scope, []byte("REGISTER_TOKEN_ADMISSION"))), qualRecordFrame(f.scope, outer))
	qualRecordPut(t, f.store, f.records.key("version", outer), qualRecordFrame(f.scope, firstOuter, body))
	h = a.host()
	a.refused("certificates of the first set", h, a.token, a.w.x.id, a.ceb.raw, stale)
	a.refused("a certificate that names no predecessor", h, a.token, a.w.x.id, a.ceb.raw, a.frame(a.signed()))
	a.predecessor = first
	_, err = a.verify(h, a.token, a.w.x.id, a.ceb.raw, a.frame(a.signed()))
	require.NoError(t, err, "the successor, naming predecessor version 0 and its hash")
	a.predecessorVersion = 1
	a.refused("another predecessor version", h, a.token, a.w.x.id, a.ceb.raw, a.frame(a.signed()))
	a.predecessorVersion = 0
	a.predecessor = qualA38Hash([]byte("another predecessor"))
	a.refused("another predecessor hash", h, a.token, a.w.x.id, a.ceb.raw, a.frame(a.signed()))
	a.predecessor = first
	for _, neighbour := range []uint64{0, 2} {
		a.namedVersion = binary.BigEndian.AppendUint64(nil, neighbour)
		a.refused("the successor named under a neighbouring version", h, a.token, a.w.x.id, a.ceb.raw, a.frame(a.signed()))
	}
	a.namedVersion = nil
	_, err = a.verify(h, a.token, a.w.x.id, a.ceb.raw, a.frame(a.signed()))
	require.NoError(t, err)
}

// sp238FaultStore keeps the native store's behaviour except that the n-th
// data read, or the n-th account load, fails.
type sp238FaultStore struct {
	state.AccountsAdapter
	failure            error
	reads, loads       int
	failRead, failLoad int
	// writes counts the key writes on accounts this store handed out and
	// saves the account saves; failWrite and failSave select the one that
	// fails (zero: none).
	writes, saves       int
	failWrite, failSave int
}

// SaveKeyValue fails the selected key write.
func (a *sp238FaultAccount) SaveKeyValue(key, value []byte) error {
	a.store.writes++
	if a.store.writes == a.store.failWrite {
		return a.store.failure
	}
	return a.UserAccountHandler.SaveKeyValue(key, value)
}

type sp238FaultAccount struct {
	state.UserAccountHandler
	store *sp238FaultStore
}

func (a *sp238FaultAccount) RetrieveValue(key []byte) ([]byte, uint32, error) {
	a.store.reads++
	if a.store.reads == a.store.failRead {
		return nil, 0, a.store.failure
	}
	return a.UserAccountHandler.RetrieveValue(key)
}

// Preserve the actual native pending-code reader through the read-fault adapter.
// This fixture wraps native accounts; it must not substitute empty code.
func (a *sp238FaultAccount) GetCode() []byte {
	return a.UserAccountHandler.(interface{ GetCode() []byte }).GetCode()
}

// AccountDataHandler gives the same fault to code that reads through the
// account's data handler.
func (a *sp238FaultAccount) AccountDataHandler() vmcommon.AccountDataHandler {
	return &sp238FaultData{a.UserAccountHandler.(vmcommon.UserAccountHandler).AccountDataHandler(), a.store}
}

type sp238FaultData struct {
	vmcommon.AccountDataHandler
	store *sp238FaultStore
}

func (d *sp238FaultData) RetrieveValue(key []byte) ([]byte, uint32, error) {
	d.store.reads++
	if d.store.reads == d.store.failRead {
		return nil, 0, d.store.failure
	}
	return d.AccountDataHandler.RetrieveValue(key)
}

func (s *sp238FaultStore) wrap(account vmcommon.AccountHandler, err error) (vmcommon.AccountHandler, error) {
	if err != nil {
		return nil, err
	}
	s.loads++
	if s.loads == s.failLoad {
		return nil, s.failure
	}
	return &sp238FaultAccount{account.(state.UserAccountHandler), s}, nil
}

// SaveAccount hands the native account, not the wrapper, to the store.
func (s *sp238FaultStore) SaveAccount(account vmcommon.AccountHandler) error {
	if wrapped, ok := account.(*sp238FaultAccount); ok {
		account = wrapped.UserAccountHandler
	}
	s.saves++
	if s.saves == s.failSave {
		return s.failure
	}
	return s.AccountsAdapter.SaveAccount(account)
}

func (s *sp238FaultStore) GetExistingAccount(address []byte) (vmcommon.AccountHandler, error) {
	return s.wrap(s.AccountsAdapter.GetExistingAccount(address))
}

func (s *sp238FaultStore) LoadAccount(address []byte) (vmcommon.AccountHandler, error) {
	return s.wrap(s.AccountsAdapter.LoadAccount(address))
}

// Each data read and each account load of an activation check fails in turn:
// the activation is refused with that failure and nothing is written.
func TestQualSP238ActivationHostRefusesOnEveryStoreFault(t *testing.T) {
	a := sp238ActivationNew(t, nil)
	h, frame := a.host(), a.frame(a.signed())
	native := a.w.x.state.store.AccountsAdapter
	fault := &sp238FaultStore{AccountsAdapter: native, failure: errors.New("selected store fault")}
	a.w.x.state.store.AccountsAdapter = fault
	_, err := a.verify(h, a.token, a.w.x.id, a.ceb.raw, frame)
	require.NoError(t, err)
	reads, loads := fault.reads, fault.loads
	require.Greater(t, reads, 5)
	require.Greater(t, loads, 2)
	for n := 1; n <= reads; n++ {
		fault.reads, fault.loads, fault.failRead, fault.failLoad = 0, 0, n, 0
		root, journal := qualSP224State(t, a.w.x.state.store)
		out, verifyErr := a.verify(h, a.token, a.w.x.id, a.ceb.raw, frame)
		// The head reader names a failed read of a head as its own refusal;
		// the other reads return the store's failure.
		require.Error(t, verifyErr, "read %d of %d", n, reads)
		if !errors.Is(verifyErr, errScopedAdmission) {
			require.ErrorIs(t, verifyErr, fault.failure, "read %d of %d", n, reads)
		}
		require.Empty(t, out.classes)
		fault.failRead = 0
		after, afterJournal := qualSP224State(t, a.w.x.state.store)
		require.Equal(t, root, after, "read %d", n)
		require.Equal(t, journal, afterJournal, "read %d", n)
	}
	for n := 1; n <= loads; n++ {
		fault.reads, fault.loads, fault.failRead, fault.failLoad = 0, 0, 0, n
		out, verifyErr := a.verify(h, a.token, a.w.x.id, a.ceb.raw, frame)
		require.Error(t, verifyErr, "load %d of %d", n, loads)
		require.Empty(t, out.classes)
	}
	fault.failLoad = 0
	_, err = a.verify(h, a.token, a.w.x.id, a.ceb.raw, frame)
	require.NoError(t, err)
}

// Known answers of the activation certificate frame, computed outside the
// product (a Python script kept with the row's evidence: its own framing,
// BLAKE2b and Ed25519). For each vector the product splits the frame into its
// slots, builds for each slot exactly the vector's signed body, and its
// signature check accepts the vector's signatures under the vector's keys
// and refuses them for another slot's body. The frame is the third argument
// of the experimental four-argument call (owner entry 349, superseding the
// three-argument form of entry 62), and the file names that endpoint.
func TestQualSP238ActivationCertificateFrameVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/sp2_38_activation_certificate_vectors.json")
	require.NoError(t, err)
	var file struct {
		Endpoint string
		Vectors  []struct {
			Name       string
			Domain     string `json:"domain_hex"`
			Scope      string `json:"scope_hex"`
			Token      string `json:"token_hex"`
			IntentID   string `json:"intent_id_hex"`
			Payload    string `json:"payload_hex"`
			Commitment string `json:"admission_commitment_hex"`
			Genesis    string `json:"genesis_ceb_hash_hex"`
			Frame      string `json:"frame_hex"`
			Slots      []struct {
				Role, Kind  string
				Source      int
				SetID       string   `json:"set_id_hex"`
				SetVersion  uint64   `json:"set_version"`
				SetHash     string   `json:"set_hash_hex"`
				Members     []string `json:"members_hex"`
				Threshold   uint64
				Body        string `json:"signed_body_hex"`
				Digest      string `json:"digest_hex"`
				Certificate string `json:"certificate_hex"`
			}
		}
	}
	require.NoError(t, json.Unmarshal(raw, &file))
	require.Equal(t, vm.DRWAActivationFunction+"(token_id, genesis_ceb, certificates, materials_frame)", file.Endpoint)
	require.Len(t, file.Vectors, 2)
	codec := sp238CEBCodec(t)
	limits := scopedAuthorityLimits{members: 16, proofs: 4, bytes: 4096, lifetime: 100}
	for _, v := range file.Vectors {
		domain, token, intent := sp238Hex(t, v.Domain), sp238Hex(t, v.Token), sp238Hex(t, v.IntentID)
		payload, err := codec.frame(domain, token, intent, sp238Hex(t, v.Commitment), sp238Hex(t, v.Genesis))
		require.NoError(t, err)
		digest := codec.hasher.Compute(string(payload))
		require.Equal(t, v.Payload, hex.EncodeToString(digest), v.Name)
		request := scopedAuthorityRequest{use: scopedActivation, phase: scopedDirect, locus: core.MetachainShardId, targetShard: core.MetachainShardId,
			domain: domain, scope: sp238Hex(t, v.Scope), subject: token, action: intent, owner: intent, digest: digest}
		certificates, err := registrationBoundedFields(codec, sp238Hex(t, v.Frame), len(v.Slots), len(v.Slots), codec.maxBytes)
		require.NoError(t, err, v.Name)
		var digests [][]byte
		for i, slot := range v.Slots {
			require.Equal(t, activationSlots[i], scopedAuthorityRequirement{slot.Role, slot.Kind, slot.Source}, "%s slot %d", v.Name, i+1)
			require.Equal(t, slot.Certificate, hex.EncodeToString(certificates[i]))
			proof, err := decodeScopedAuthorityProof(codec, limits, certificates[i], activationSlots[i])
			require.NoError(t, err)
			set := scopedAuthoritySet{id: sp238Hex(t, slot.SetID), hash: sp238Hex(t, slot.SetHash), version: slot.SetVersion, threshold: slot.Threshold}
			for _, member := range slot.Members {
				set.members = append(set.members, sp238Hex(t, member))
			}
			require.Equal(t, set.id, proof.id)
			require.Equal(t, set.hash, proof.hash)
			require.Equal(t, set.version, proof.version)
			body, err := scopedAuthorityCertificate(codec, request, proof, set)
			require.NoError(t, err)
			require.Equal(t, slot.Body, hex.EncodeToString(body), "%s slot %d: the signed body", v.Name, i+1)
			signed := codec.hasher.Compute(string(body))
			require.Equal(t, slot.Digest, hex.EncodeToString(signed))
			digests = append(digests, signed)
			require.NoError(t, verifyProgrammeAuthoritySignatures("ED25519_M_OF_N", set.threshold, set.members, proof.indices, proof.signatures,
				signed, limits.members, limits.bytes), "%s slot %d", v.Name, i+1)
			if i > 0 {
				require.Error(t, verifyProgrammeAuthoritySignatures("ED25519_M_OF_N", set.threshold, set.members, proof.indices, proof.signatures,
					digests[i-1], limits.members, limits.bytes), "%s slot %d against the body of slot %d", v.Name, i+1, i)
			}
		}
	}
}

// "Activation uses only these canonical-final installed sets" (Part A
// L2347-2351). A token whose programme authority sets are not installed is
// refused, whatever the intent's body and the certificates say; so is one
// whose installation is of another set list, lacks a set's body, or holds a
// body that is not the hash it is stored under.
func TestQualSP238ActivationHostRefusesATokenWhoseSetsAreNotInstalled(t *testing.T) {
	setKey := func(hash []byte) []byte {
		return append([]byte(core.ProtectedKeyPrefix+"DRWA@programAuthority@set@"), hash...)
	}
	for label, change := range map[string]func(*sp238Activation){
		"no installation": func(a *sp238Activation) { qualRecordPut(a.t, a.w.x.state.store, a.installedKey, nil) },
		"an installation without the Program Administration set": func(a *sp238Activation) {
			qualRecordPut(a.t, a.w.x.state.store, a.installedKey, a.installation(&a.w.ctx.admission))
		},
		"an installation with a third set": func(a *sp238Activation) {
			qualRecordPut(a.t, a.w.x.state.store, setKey(a.w.ctx.independent.bodyHash), a.w.ctx.independent.body)
			qualRecordPut(a.t, a.w.x.state.store, a.installedKey, a.installation(&a.w.ctx.admission, &a.w.ctx.pa, &a.w.ctx.independent))
		},
		"a set's body is missing": func(a *sp238Activation) { qualRecordPut(a.t, a.w.x.state.store, setKey(a.w.ctx.pa.bodyHash), nil) },
		"another body under a set's hash": func(a *sp238Activation) {
			qualRecordPut(a.t, a.w.x.state.store, setKey(a.w.ctx.pa.bodyHash), a.w.ctx.independent.body)
		},
	} {
		a := sp238ActivationNew(t, nil)
		frame := a.frame(a.signed())
		_, err := a.verify(a.host(), a.token, a.w.x.id, a.ceb.raw, frame)
		require.NoError(t, err, label)
		change(a)
		a.refused(label, a.host(), a.token, a.w.x.id, a.ceb.raw, frame)
	}
}

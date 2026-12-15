package drwa

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/vm"
)

// These are the admitted C01 item-29 leaves 1-3 and Programme-2 option A.
// Class/head seal: X52 packet SHA256SUMS
// 1a346092240f9dfd870a54fc1841848a8520cec326f13913365a4386b40548bd,
// independently ADMITted by X41 on 14 December. The token/current-head target
// below remains a derived TEST-ONLY parameter; no fixture is a production
// default, current CEB, authentic-source input or execution approval.
const (
	x38D1ClassHeadSeal    = "1a346092240f9dfd870a54fc1841848a8520cec326f13913365a4386b40548bd"
	x38D1Programme        = "synthetic-sp2-03-programme-2"
	x38D1OriginHex        = "4bee7444875488423d448d81cfe065d6132f5b4eda1c26b81bd1355d95940e3b"
	x38D1AuthorityIDHex   = "ff7f5aaf7c0ab833fd136ed38baf182a7f19823cffbf70d782bcbea2ea8929c7"
	x38D1AuthorityHashHex = "282adf09079e19b3b258595ea7c1a2f32ff748bb1ac40aa8b4b99796de4b8bac"
	x38D1OriginShard      = uint32(1) // Native-derived by a5ca1e213cce; ADMITted in the same X41 review.
)

var errX38D1Consent = errors.New("test-only consent refusal")

func x38D1Hex(t *testing.T, value string) []byte {
	t.Helper()
	out, err := hex.DecodeString(value)
	require.NoError(t, err)
	return out
}

func x38D1CloneScope(in d1AdminConsentScope) d1AdminConsentScope {
	out := d1AdminConsentScope{domain: bytes.Clone(in.domain), token: bytes.Clone(in.token), program: bytes.Clone(in.program),
		target: bytes.Clone(in.target), address: bytes.Clone(in.address)}
	for _, role := range in.roles {
		out.roles = append(out.roles, bytes.Clone(role))
	}
	return out
}

type x38D1ConsentVerifier struct {
	want, seen []d1AdminConsentScope
	err        error
}

func (v *x38D1ConsentVerifier) IsInterfaceNil() bool { return v == nil }
func (v *x38D1ConsentVerifier) VerifyD1AdminConsent(got d1AdminConsentScope) error {
	v.seen = append(v.seen, x38D1CloneScope(got))
	if v.err != nil {
		return v.err
	}
	for _, want := range v.want {
		if bytes.Equal(want.domain, got.domain) && bytes.Equal(want.token, got.token) &&
			bytes.Equal(want.program, got.program) && bytes.Equal(want.target, got.target) &&
			bytes.Equal(want.address, got.address) && len(want.roles) == len(got.roles) {
			equal := true
			for i := range want.roles {
				equal = equal && bytes.Equal(want.roles[i], got.roles[i])
			}
			if equal {
				return nil
			}
		}
	}
	return errX38D1Consent
}

type x38D1World struct {
	codec     *registrationRecords
	reader    *sp238AdminReader
	consent   *x38D1ConsentVerifier
	body      *cebBody
	selection d1AdminSelection
	intent    bootstrapIntentBody
	manager   []byte
}

func x38D1WorldNew(t *testing.T, edit func(*x38D1World)) *x38D1World {
	t.Helper()
	origin := x38D1Hex(t, x38D1OriginHex)
	authority := cebAuthority{purpose: []byte(scopedSA), setID: x38D1Hex(t, x38D1AuthorityIDHex),
		version: 0, hash: x38D1Hex(t, x38D1AuthorityHashHex)}
	token := []byte("C01-abcdef")
	program := []byte(x38D1Programme)
	domain := []byte("test-only-c01-network-domain")
	target := bytes.Repeat([]byte{0xa1}, 32) // TEST-ONLY derived-current-head parameter; no head/hash is selected.
	bindings := sp238AdminBindings(map[string][][]byte{
		core.ESDTRoleLocalBurn: {origin}, core.ESDTRoleLocalMint: {origin}},
		core.ESDTRoleLocalBurn, core.ESDTRoleLocalMint)
	w := &x38D1World{
		manager: ReservedManagerAddress(),
		reader: &sp238AdminReader{record: vm.DRWATokenAdminRecord{Owner: ReservedManagerAddress(),
			TokenType: []byte(core.FungibleESDT), CanAddSpecialRoles: true}},
		body: &cebBody{epoch: 1, programID: program, token: token, tokenType: uint32(core.Fungible),
			supplyOrigin: bytes.Clone(origin), supplyOriginShard: x38D1OriginShard, supplyAuthoritySetID: bytes.Clone(authority.setID),
			authorities: []cebAuthority{{purpose: bytes.Clone(authority.purpose), setID: bytes.Clone(authority.setID),
				version: authority.version, hash: bytes.Clone(authority.hash)}}, tokenAdminRoleBindings: bindings, closurePlan: []byte("preserve-and-close")},
		selection: d1AdminSelection{networkDomain: bytes.Clone(domain), target: bytes.Clone(target), supplyOrigin: bytes.Clone(origin),
			supplyOriginShard: x38D1OriginShard, executionShards: 3, supplyAuthority: cebAuthority{purpose: bytes.Clone(authority.purpose),
				setID: bytes.Clone(authority.setID), version: authority.version, hash: bytes.Clone(authority.hash)}},
		intent: bootstrapIntentBody{networkDomain: domain, issuer: bytes.Repeat([]byte{0x31}, 32), programID: program,
			intentNonce: []byte("test-only-intent"), requestedTokenFamily: []byte(core.FungibleESDT),
			creationProfile: []byte("test-only-registered-profile"), nameCommitment: []byte("name"), tickerCommitment: []byte("ticker"),
			propertyCommitment: []byte("properties"), publicSchemaProfile: []byte("test-only-schema"),
			issuerProgramAdmissionDecision: []byte("test-only-admission"), proposedProgramAuthoritySetBodies: [][]byte{[]byte("test-only-head")},
			proposedProgramAuthoritySetHashes: [][]byte{bytes.Repeat([]byte{0x32}, 32)}, closurePlan: []byte("preserve-and-close"),
			networkProfile: []byte("test-only-network-profile"), expiry: HeaderMilliseconds(1)},
	}
	if edit != nil {
		edit(w)
	}
	store := qualRegistrationStore(t, 0)
	var err error
	w.codec, err = newRegistrationRecords(store, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 1<<16)
	require.NoError(t, err)
	policy, err := encodeC01PolicyFields(w.codec)
	require.NoError(t, err)
	w.body.transferMode, w.body.capabilityMatrix, w.body.eligibilityPolicy = policy.transferMode, policy.capabilityMatrix, policy.eligibilityPolicy
	encoded, digest, id, err := w.codec.identity(w.intent)
	require.NoError(t, err)
	open := &bootstrapIntentRecord{body: w.intent, encoded: encoded, digest: digest, status: "OPEN"}
	writes, err := w.codec.consumptionWrites(id, open, w.body.token, w.manager)
	require.NoError(t, err)
	for _, write := range writes {
		qualRecordPut(t, store, write.key, write.value)
	}
	want := d1AdminConsentScope{domain: bytes.Clone(w.selection.networkDomain), token: bytes.Clone(w.body.token),
		program: bytes.Clone(w.body.programID), target: bytes.Clone(w.selection.target), address: bytes.Clone(w.body.supplyOrigin),
		roles: [][]byte{[]byte(core.ESDTRoleLocalBurn), []byte(core.ESDTRoleLocalMint)}}
	w.consent = &x38D1ConsentVerifier{want: []d1AdminConsentScope{want}}
	return w
}

func TestQualX38D1AdminPreimageUsesNativeAssociationAndIndependentDerivation(t *testing.T) {
	w := x38D1WorldNew(t, nil)
	root, err := w.codec.state.accounts.RootHash()
	require.NoError(t, err)
	journal := w.codec.state.accounts.JournalLen()
	got, err := w.codec.produceNativeD1AdminPreimage(w.reader, w.consent, w.body, w.selection)
	require.NoError(t, err)

	// Independent second derivation: literal native Batch wire framing and a
	// fresh BLAKE2b instance; no product preimage/hash helper is called.
	flags := []byte{0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0}
	wantBytes := qualRecordFrame([]byte("DRWA/TOKEN_ADMIN_STATE/experimental1"), w.body.token,
		binary.BigEndian.AppendUint64(nil, w.body.epoch), ReservedManagerAddress(), []byte(core.FungibleESDT),
		[]byte("TERMINAL_SAFE_V1"), flags, w.body.tokenAdminRoleBindings,
		binary.BigEndian.AppendUint32(nil, w.selection.executionShards))
	wantDigest := blake2b.NewBlake2b().Compute(string(wantBytes))
	require.Equal(t, wantBytes, got.bytes)
	require.Equal(t, wantDigest, got.digest)
	require.Len(t, w.consent.seen, 1)
	viaInstalledHash, err := w.codec.tokenAdminStateHash(w.body.token, w.body.epoch, w.reader.record,
		w.body.tokenAdminRoleBindings, w.selection.executionShards)
	require.NoError(t, err)
	require.Equal(t, wantDigest, viaInstalledHash)

	// A pre-populated CEB field is accepted only when it is the derivation.
	w.body.expectedTokenAdminStateHash = bytes.Clone(wantDigest)
	again, err := w.codec.produceNativeD1AdminPreimage(w.reader, w.consent, w.body, w.selection)
	require.NoError(t, err)
	require.Equal(t, got, again)
	after, err := w.codec.state.accounts.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Equal(t, journal, w.codec.state.accounts.JournalLen())
}

func TestQualX38D1InstalledPreimageBoundsFailClosed(t *testing.T) {
	w := x38D1WorldNew(t, nil)
	w.codec.maxBytes = 1
	_, err := w.codec.tokenAdminStatePreimage(w.body.token, w.body.epoch, w.reader.record,
		w.body.tokenAdminRoleBindings, w.selection.executionShards)
	require.ErrorIs(t, err, ErrSetupAdminState)
	_, err = w.codec.tokenAdminStateHash(w.body.token, w.body.epoch, w.reader.record,
		w.body.tokenAdminRoleBindings, w.selection.executionShards)
	require.ErrorIs(t, err, ErrSetupAdminState)
}

func TestQualX38D1AdminPreimageHostileVectors(t *testing.T) {
	otherOrigin := bytes.Repeat([]byte{0x61}, 32)
	cases := map[string]func(*x38D1World){
		"zero epoch":                                 func(w *x38D1World) { w.body.epoch = 0 },
		"another programme":                          func(w *x38D1World) { w.body.programID = []byte("other-programme") },
		"another token family":                       func(w *x38D1World) { w.body.tokenType = uint32(core.SemiFungible) },
		"another admitted origin":                    func(w *x38D1World) { w.selection.supplyOrigin = otherOrigin },
		"another CEB origin":                         func(w *x38D1World) { w.body.supplyOrigin = otherOrigin },
		"another admitted origin shard":              func(w *x38D1World) { w.selection.supplyOriginShard = 2 },
		"another CEB origin shard":                   func(w *x38D1World) { w.body.supplyOriginShard = 2 },
		"origin shard outside execution set":         func(w *x38D1World) { w.selection.executionShards = 1 },
		"no execution shards":                        func(w *x38D1World) { w.selection.executionShards = 0 },
		"no pending canonical target":                func(w *x38D1World) { w.selection.target = nil },
		"another authority purpose":                  func(w *x38D1World) { w.selection.supplyAuthority.purpose = []byte(scopedPA) },
		"another authority identifier":               func(w *x38D1World) { w.selection.supplyAuthority.setID[0] ^= 1 },
		"another authority version":                  func(w *x38D1World) { w.selection.supplyAuthority.version++ },
		"another authority hash":                     func(w *x38D1World) { w.selection.supplyAuthority.hash[0] ^= 1 },
		"another CEB authority identifier":           func(w *x38D1World) { w.body.authorities[0].setID[0] ^= 1 },
		"another supply-policy authority identifier": func(w *x38D1World) { w.body.supplyAuthoritySetID[0] ^= 1 },
		"missing authority":                          func(w *x38D1World) { w.body.authorities = nil },
		"another association manager":                func(w *x38D1World) { w.manager = bytes.Repeat([]byte{0x62}, 32) },
		"another association network":                func(w *x38D1World) { w.intent.networkDomain = []byte("other-network") },
		"another association programme":              func(w *x38D1World) { w.intent.programID = []byte("other-programme") },
		"another association family":                 func(w *x38D1World) { w.intent.requestedTokenFamily = []byte(core.SemiFungibleESDT) },
		"another association closure":                func(w *x38D1World) { w.intent.closurePlan = []byte("burn-and-retire") },
		"another native manager":                     func(w *x38D1World) { w.reader.record.Owner = bytes.Repeat([]byte{0x63}, 32) },
		"another native family":                      func(w *x38D1World) { w.reader.record.TokenType = []byte(core.SemiFungibleESDT) },
		"weaker native property profile":             func(w *x38D1World) { w.reader.record.CanAddSpecialRoles = false },
		"non-baseline native role": func(w *x38D1World) {
			w.reader.record.Roles = []vm.DRWATokenRoleHolder{{Address: bytes.Clone(w.body.supplyOrigin), Roles: [][]byte{[]byte(core.ESDTRoleLocalMint)}}}
		},
		"malformed proposed bindings": func(w *x38D1World) { w.body.tokenAdminRoleBindings = nil },
		"missing local burn": func(w *x38D1World) {
			w.body.tokenAdminRoleBindings = sp238AdminBindings(map[string][][]byte{core.ESDTRoleLocalMint: {w.body.supplyOrigin}}, core.ESDTRoleLocalMint)
		},
		"missing local mint": func(w *x38D1World) {
			w.body.tokenAdminRoleBindings = sp238AdminBindings(map[string][][]byte{core.ESDTRoleLocalBurn: {w.body.supplyOrigin}}, core.ESDTRoleLocalBurn)
		},
		"supply role at another address": func(w *x38D1World) {
			w.body.tokenAdminRoleBindings = sp238AdminBindings(map[string][][]byte{
				core.ESDTRoleLocalBurn: {w.body.supplyOrigin}, core.ESDTRoleLocalMint: {otherOrigin}},
				core.ESDTRoleLocalBurn, core.ESDTRoleLocalMint)
		},
		"claimed digest differs": func(w *x38D1World) { w.body.expectedTokenAdminStateHash = bytes.Repeat([]byte{0x64}, 32) },
		"native read fails":      func(w *x38D1World) { w.reader.err = errors.New("native read failed") },
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			w := x38D1WorldNew(t, edit)
			_, err := w.codec.produceNativeD1AdminPreimage(w.reader, w.consent, w.body, w.selection)
			require.ErrorIs(t, err, ErrD1AdminPreimage)
		})
	}
	t.Run("token differs from immutable association", func(t *testing.T) {
		w := x38D1WorldNew(t, nil)
		w.body.token = []byte("BAD-abcdef")
		_, err := w.codec.produceNativeD1AdminPreimage(w.reader, w.consent, w.body, w.selection)
		require.ErrorIs(t, err, ErrD1AdminPreimage)
	})
	t.Run("privileged consent refuses", func(t *testing.T) {
		w := x38D1WorldNew(t, nil)
		w.consent.err = errX38D1Consent
		_, err := w.codec.produceNativeD1AdminPreimage(w.reader, w.consent, w.body, w.selection)
		require.ErrorIs(t, err, ErrD1AdminPreimage)
		require.ErrorIs(t, err, errX38D1Consent)
	})
	t.Run("nil producer dependencies", func(t *testing.T) {
		w := x38D1WorldNew(t, nil)
		for _, run := range []func() error{
			func() error {
				_, err := (*registrationRecords)(nil).produceNativeD1AdminPreimage(w.reader, w.consent, w.body, w.selection)
				return err
			},
			func() error {
				_, err := w.codec.produceNativeD1AdminPreimage(nil, w.consent, w.body, w.selection)
				return err
			},
			func() error {
				_, err := w.codec.produceNativeD1AdminPreimage(w.reader, nil, w.body, w.selection)
				return err
			},
			func() error {
				_, err := w.codec.produceNativeD1AdminPreimage(w.reader, w.consent, nil, w.selection)
				return err
			},
		} {
			require.ErrorIs(t, run(), ErrD1AdminPreimage)
		}
	})
}

func TestQualX38D1ConsentHostileVectorPerSemanticField(t *testing.T) {
	w := x38D1WorldNew(t, nil)
	want := x38D1CloneScope(w.consent.want[0])
	cases := map[string]func(*d1AdminConsentScope){
		"domain":    func(s *d1AdminConsentScope) { s.domain = []byte("another-domain") },
		"token":     func(s *d1AdminConsentScope) { s.token = []byte("BAD-abcdef") },
		"programme": func(s *d1AdminConsentScope) { s.program = []byte("another-programme") },
		"target":    func(s *d1AdminConsentScope) { s.target[0] ^= 1 },
		"address":   func(s *d1AdminConsentScope) { s.address[0] ^= 1 },
		"roles":     func(s *d1AdminConsentScope) { s.roles[0] = []byte(core.ESDTRoleLocalMint) },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			hostile := x38D1CloneScope(want)
			mutate(&hostile)
			require.ErrorIs(t, w.consent.VerifyD1AdminConsent(hostile), errX38D1Consent)
		})
	}
}

func TestQualX38D1PreimageMutantPerEncodedField(t *testing.T) {
	w := x38D1WorldNew(t, nil)
	got, err := w.codec.produceNativeD1AdminPreimage(w.reader, w.consent, w.body, w.selection)
	require.NoError(t, err)
	fields := [][]byte{[]byte(tokenAdminStateTag), bytes.Clone(w.body.token), binary.BigEndian.AppendUint64(nil, w.body.epoch),
		ReservedManagerAddress(), []byte(core.FungibleESDT), []byte(tokenAdminProfile),
		{0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0}, bytes.Clone(w.body.tokenAdminRoleBindings),
		binary.BigEndian.AppendUint32(nil, w.selection.executionShards)}
	for i, name := range []string{"tag", "token", "epoch", "manager", "token type", "profile", "flags", "role bindings", "shards"} {
		t.Run(name, func(t *testing.T) {
			mutant := make([][]byte, len(fields))
			for j := range fields {
				mutant[j] = bytes.Clone(fields[j])
			}
			mutant[i] = append(mutant[i], byte(0xff))
			digest := blake2b.NewBlake2b().Compute(string(qualRecordFrame(mutant...)))
			require.NotEqual(t, got.digest, digest, "the independent assertion must kill the field-omission/substitution mutant")
		})
	}
}

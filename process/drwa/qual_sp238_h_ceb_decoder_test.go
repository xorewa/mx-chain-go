package drwa

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"
)

// sp238CEB is a CEB of the format for a token, with the materials of all its
// dependencies. The materials are synthetic: their inner forms are other
// rows'.
type sp238CEB struct {
	body       *cebBody
	raw, hash  []byte
	materials  [][]byte
	references []LocalDependencyReference
}

func sp238NewCEB(t *testing.T, token string, epoch uint64, plan string, change func(*cebBody)) *sp238CEB {
	t.Helper()
	codec := sp238CEBCodec(t)
	material := func(name string) []byte { return []byte("synthetic material of " + name) }
	names := []string{"PROGRAM_ADMINISTRATION", "PROGRAM_RECOVERY", "gas-schedule", "schema", cebManifestKind}
	b := &cebBody{epoch: epoch, programID: []byte("programme-1"), token: []byte(token), tokenType: 1,
		supplyOrigin: bytes.Repeat([]byte{7}, 32), supplyOriginShard: 1, supplyAuthoritySetID: []byte("supply-set"),
		expectedTokenAdminStateHash: sp226Hash([]byte("admin state")), closurePlan: []byte(plan),
		terminalBurnWithoutOriginSignature: plan == "burn-and-retire", terminalSemanticsHash: sp226Hash([]byte("terminal")),
		manifest: LocalDependencyReference{[]byte(cebManifestKind), []byte("drwa-manifest"), []byte{3}, sp226Hash(material(names[4]))},
		authorities: []cebAuthority{{[]byte(names[0]), []byte("pa-set"), 1, sp226Hash(material(names[0]))},
			{[]byte(names[1]), []byte("pr-set"), 1, sp226Hash(material(names[1]))}},
		dependencies: []LocalDependencyReference{{[]byte(names[2]), []byte("network"), []byte{9}, sp226Hash(material(names[2]))},
			{[]byte(names[3]), []byte("public"), []byte{2}, sp226Hash(material(names[3]))}}}
	if change != nil {
		change(b)
	}
	// The order of both lists is that of their framed identities, which puts
	// a shorter purpose or kind first.
	sp238SortCEB(b)
	raw, err := encodeCEB(codec, b)
	require.NoError(t, err)
	out := &sp238CEB{body: b, raw: raw, hash: sp226Hash(raw), references: b.references()}
	for _, r := range out.references {
		out.materials = append(out.materials, material(strings.TrimPrefix(string(r.Kind), cebAuthorityKind)))
	}
	return out
}

// install puts the CEB on a node through the product's replica writer.
func (c *sp238CEB) install(t *testing.T, gate *LocalDependencyGate, skip int) {
	t.Helper()
	for i, r := range c.references {
		if i == skip {
			continue
		}
		require.NoError(t, gate.installDependency(r, c.materials[i]))
	}
	hash, err := gate.installBody(c.body.token, c.body.epoch, c.raw)
	require.NoError(t, err)
	require.Equal(t, c.hash, hash)
	require.NoError(t, gate.installCurrent(c.body.token, c.body.epoch, c.hash))
}

func (c *sp238CEB) commitment(t *testing.T) []byte {
	t.Helper()
	out, err := LocalDependencyCommitment(blake2b.NewBlake2b(), c.references)
	require.NoError(t, err)
	return out
}

func sp238Gate(t *testing.T, store *qualNativeStore) *LocalDependencyGate {
	t.Helper()
	gate, err := NewLocalDependencyGate(ArgsLocalDependencyGate{Accounts: store, Marshaller: &marshal.GogoProtoMarshalizer{},
		Hasher: blake2b.NewBlake2b(), RecordBytes: 4096})
	require.NoError(t, err)
	require.NoError(t, gate.InstallCEBDecoder())
	return gate
}

// The first producer of SP2-26's check: a node's gate with the one CEB
// decoder. A CEB of the format, installed with all its dependencies, is
// admitted with the dependency hash of its own list and with no other. A body
// that is not of the format, a pointer of another body, a missing or altered
// dependency, another token's body and a node with nothing refuse.
func TestQualSP238GateWithTheCEBDecoder(t *testing.T) {
	token := "TOKEN-abcdef"
	ceb := sp238NewCEB(t, token, 1, "burn-and-retire", nil)

	store := qualRegistrationStore(t, 0)
	gate := sp238Gate(t, store)
	require.ErrorIs(t, gate.InstallCEBDecoder(), errCurrentLocalDependency, "a second decoder")
	require.Error(t, gate.VerifyCurrent([]byte(token), 1, ceb.hash, ceb.commitment(t)), "nothing installed")
	ceb.install(t, gate, -1)
	require.NoError(t, gate.VerifyCurrent([]byte(token), 1, ceb.hash, ceb.commitment(t)))
	hash, dependency, err := gate.VerifyCurrentEpoch([]byte(token), 1)
	require.NoError(t, err)
	require.Equal(t, ceb.hash, hash)
	require.Equal(t, ceb.commitment(t), dependency)

	for label, refused := range map[string]error{
		"another dependency hash":   gate.VerifyCurrent([]byte(token), 1, ceb.hash, sp226Hash([]byte("other"))),
		"the authority bundle hash": gate.VerifyCurrent([]byte(token), 1, ceb.hash, ceb.body.authorityBundleHashOf(t)),
		"another epoch":             gate.VerifyCurrent([]byte(token), 2, ceb.hash, ceb.commitment(t)),
		"another body hash":         gate.VerifyCurrent([]byte(token), 1, sp226Hash([]byte("other")), ceb.commitment(t)),
		"another token":             gate.VerifyCurrent([]byte("OTHER-abcdef"), 1, ceb.hash, ceb.commitment(t)),
	} {
		require.Error(t, refused, label)
	}

	// One dependency missing, each in turn: authority sets and the others.
	for missing := range ceb.references {
		s := qualRegistrationStore(t, 0)
		g := sp238Gate(t, s)
		ceb.install(t, g, missing)
		require.Error(t, g.VerifyCurrent([]byte(token), 1, ceb.hash, ceb.commitment(t)), "dependency %d missing", missing)
		require.NoError(t, g.installDependency(ceb.references[missing], ceb.materials[missing]))
		require.NoError(t, g.VerifyCurrent([]byte(token), 1, ceb.hash, ceb.commitment(t)), "dependency %d supplied", missing)
	}

	// A body stored under this token that names another token, and bytes that
	// are no CEB of the format: stored as prestate, since the writer only
	// stores bytes; the decoder refuses them when they are used.
	for label, raw := range map[string][]byte{
		"another token's CEB":       sp238NewCEB(t, "OTHER-abcdef", 1, "burn-and-retire", nil).raw,
		"an epoch-2 CEB at epoch 1": sp238NewCEB(t, token, 2, "burn-and-retire", nil).raw,
		"no CEB of the format":      sp226Body(1, ceb.references...),
	} {
		s := qualRegistrationStore(t, 0)
		g := sp238Gate(t, s)
		sp226Put(t, s, token, 1, raw, map[string][]byte{}, nil)
		for i, r := range ceb.references {
			require.NoError(t, g.installDependency(r, ceb.materials[i]))
		}
		require.Error(t, g.VerifyCurrent([]byte(token), 1, sp226Hash(raw), ceb.commitment(t)), label)
	}
}

func (b *cebBody) authorityBundleHashOf(t *testing.T) []byte {
	t.Helper()
	decoded, err := decodeCEB(sp238CEBCodec(t), func() []byte { raw, _ := encodeCEB(sp238CEBCodec(t), b); return raw }())
	require.NoError(t, err)
	return decoded.authorityBundleHash
}

// The decoder's own answers, without a gate.
func TestQualSP238CEBDecoderAnswers(t *testing.T) {
	codec := sp238CEBCodec(t)
	_, err := newCEBDecoder(nil)
	require.ErrorIs(t, err, errCEBBody)
	d, err := newCEBDecoder(codec)
	require.NoError(t, err)
	require.False(t, d.IsInterfaceNil())
	require.True(t, (*cebDecoder)(nil).IsInterfaceNil())

	token := []byte("TOKEN-abcdef")
	ceb := sp238NewCEB(t, string(token), 3, "preserve-and-close", func(b *cebBody) { b.tokenType = 4 })
	pointer := func(epoch uint64, hash []byte) []byte {
		return qualRecordFrame(binary.BigEndian.AppendUint64(nil, epoch), hash)
	}
	require.NoError(t, d.VerifyCurrent(token, pointer(3, ceb.hash), ceb.raw))
	for label, refused := range map[string]error{
		"another token":             d.VerifyCurrent([]byte("OTHER-abcdef"), pointer(3, ceb.hash), ceb.raw),
		"a pointer of epoch 2":      d.VerifyCurrent(token, pointer(2, ceb.hash), ceb.raw),
		"a pointer of another hash": d.VerifyCurrent(token, pointer(3, sp226Hash([]byte("x"))), ceb.raw),
		"a pointer of one field":    d.VerifyCurrent(token, qualRecordFrame(ceb.hash), ceb.raw),
		"a seven-byte epoch":        d.VerifyCurrent(token, qualRecordFrame(make([]byte, 7), ceb.hash), ceb.raw),
		"no body of the format":     d.VerifyCurrent(token, pointer(3, ceb.hash), []byte("body")),
	} {
		require.ErrorIs(t, refused, errCEBBody, label)
	}

	references, err := d.Dependencies(ceb.raw)
	require.NoError(t, err)
	require.Equal(t, ceb.references, references)
	require.Len(t, references, 5)
	require.Equal(t, cebManifestKind, string(references[2].Kind))
	require.Equal(t, "authority:PROGRAM_RECOVERY", string(references[0].Kind))
	require.Equal(t, "authority:PROGRAM_ADMINISTRATION", string(references[1].Kind))
	_, err = d.Dependencies([]byte("body"))
	require.ErrorIs(t, err, errCEBBody)

	require.NoError(t, d.VerifyDependency(references[0], ceb.materials[0]))
	require.ErrorIs(t, d.VerifyDependency(references[0], ceb.materials[1]), errCEBBody)
	require.ErrorIs(t, d.VerifyDependency(references[0], nil), errCEBBody)

	fields, err := d.LifecycleFields(ceb.raw)
	require.NoError(t, err)
	require.Equal(t, lifecycleCEBFields{closurePlan: []byte("preserve-and-close"), supplyOrigin: bytes.Repeat([]byte{7}, 32),
		supplyOriginShard: 1, tokenType: 4}, fields)
	_, err = d.LifecycleFields([]byte("body"))
	require.ErrorIs(t, err, errCEBBody)

	// The token-admin fields, as the body carries them, and the supply origin.
	bound := sp238NewCEB(t, string(token), 3, "preserve-and-close", func(b *cebBody) { b.tokenAdminRoleBindings = []byte("role bindings") })
	admin, err := d.AdminState(bound.raw)
	require.NoError(t, err)
	require.Equal(t, cebAdminState{token: token, epoch: 3, roleBindings: []byte("role bindings"), expectedStateHash: sp226Hash([]byte("admin state")),
		supplyOrigin: bytes.Repeat([]byte{7}, 32), supplyOriginShard: 1, tokenType: 1}, admin)
	_, err = d.AdminState([]byte("body"))
	require.ErrorIs(t, err, errCEBBody)
}

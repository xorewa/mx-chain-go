package drwa

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/stretchr/testify/require"
)

// This is a native read of normal public CEB material only. It never installs
// a competent policy, applied plane, supply ingress or permission to issue.
func TestQualF6NativeSupplyCurrentAuthorityMaterial(t *testing.T) {
	store := qualRegistrationStore(t, 0)
	gate := sp238Gate(t, store)
	codec := gate.codec
	bounds := &InitialProgrammeLimits{RecordBytes: 4096, FieldBytes: 2048, RoleBytes: 64, Members: 10}
	bodies, err := newAuthorityBodyCodec(codec, authorityBodyBounds{4096, 2048, 64, 10})
	require.NoError(t, err)
	materials := make(map[string][]byte)
	refs := make(map[string]cebAuthority)
	expected := make(map[string]scopedAuthoritySet)
	for i, role := range []string{scopedPA, scopedSA} {
		// Existing public corpus; no private credentials, signatures or
		// current authority claims are produced in this read test.
		fields, err := codec.unframe(qualB9Bytes(t, []string{"A_body", "C_body"}[i]), 9)
		require.NoError(t, err)
		scope, err := codec.unframe(fields[6], 3)
		require.NoError(t, err)
		scope[0], scope[2] = []byte(role), []byte("programme-1")
		fields[6], err = codec.frame(scope...)
		require.NoError(t, err)
		raw, err := codec.frame(fields...)
		require.NoError(t, err)
		body, err := bodies.decode(raw)
		require.NoError(t, err)
		materials[role], err = codec.frame([]byte(authorityBodyHashTag), raw)
		require.NoError(t, err)
		refs[role] = cebAuthority{purpose: body.role, setID: body.id,
			version: binary.BigEndian.Uint64(body.version), hash: body.hash}
		expected[role] = activationSet(body)
	}
	ceb := sp238NewCEB(t, sp238SToken, 1, "preserve-and-close", func(b *cebBody) {
		b.authorities = append(b.authorities, refs[scopedPA], refs[scopedSA])
		b.supplyAuthoritySetID = refs[scopedSA].setID
	})
	for i, ref := range ceb.references {
		for role, material := range materials {
			if string(ref.Kind) == cebAuthorityKind+role {
				ceb.materials[i] = material
			}
		}
	}
	ceb.install(t, gate, -1)
	_, err = store.Commit()
	require.NoError(t, err)
	before, journal := qualSP224State(t, store)
	current, err := gate.current.resolve(ceb.body.token, ceb.body.epoch, ceb.hash)
	require.NoError(t, err)
	material, err := readNativeSupplyAuthorityMaterial(current, bounds)
	require.NoError(t, err)
	require.True(t, sameNativeSupplyAuthoritySet(expected[scopedPA], activationSet(material.pa)))
	require.True(t, sameNativeSupplyAuthoritySet(expected[scopedSA], activationSet(material.sa)))
	require.False(t, sameNativeSupplyAuthoritySet(expected[scopedPA], activationSet(material.sa)))
	_, err = readNativeSupplyAuthorityMaterial(current, nil)
	require.ErrorIs(t, err, errSupplyAccounting)
	after, afterJournal := qualSP224State(t, store)
	require.Equal(t, before, after)
	require.Equal(t, journal, afterJournal)
}

// This test-only dependency is never a competent PA/SA policy. A native
// unavailable-plane observation must precede it.
type f6UnavailableSupplyActionPolicy struct{ calls int }

func (p *f6UnavailableSupplyActionPolicy) IsInterfaceNil() bool { return p == nil }
func (p *f6UnavailableSupplyActionPolicy) ReadSupplyAction(*HeaderTimeContext, lifecycleReadView, []byte) (supplyActionPolicy, error) {
	p.calls++
	return supplyActionPolicy{}, errSupplyAccounting
}

// Independently installed native role facts precede first supply authority.
// These are ordinary SETUP role-provisioning stages, not positive admission,
// current authority, minting or full F09 evidence.
func TestQualF6NativeFirstSupplyAdminFacts(t *testing.T) {
	origin := bytes.Repeat([]byte{7}, 32)
	shard := sp238SCoordinator(t, 0).ComputeId(origin)
	for _, tc := range []struct {
		name             string
		bound, installed []string
		ok               bool
	}{
		{"both provisioned", []string{core.ESDTRoleLocalBurn, core.ESDTRoleLocalMint}, []string{core.ESDTRoleLocalBurn, core.ESDTRoleLocalMint}, true},
		{"awaiting burn", []string{core.ESDTRoleLocalBurn, core.ESDTRoleLocalMint}, []string{core.ESDTRoleLocalMint}, false},
		{"awaiting mint", []string{core.ESDTRoleLocalBurn, core.ESDTRoleLocalMint}, []string{core.ESDTRoleLocalBurn}, false},
		{"incomplete intended target", []string{core.ESDTRoleLocalMint}, []string{core.ESDTRoleLocalMint}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			roles := make(map[string][][]byte)
			for _, role := range tc.bound {
				roles[role] = [][]byte{origin}
			}
			ceb := sp238NewCEB(t, sp238SToken, 1, "preserve-and-close", func(b *cebBody) {
				b.tokenType, b.supplyOrigin, b.supplyOriginShard = uint32(core.Fungible), origin, shard
				b.tokenAdminRoleBindings = sp238AdminBindings(roles, tc.bound...)
			})
			token := ceb.body.token
			n := sp238SShard(t, shard, ceb, qualRecordFrame(token, sp226Hash([]byte("intent")), []byte("Active"), sp226Hash([]byte("readiness"))))
			setup := n.withSetup()
			sp238Put(t, n.store, append([]byte(adminTokenKeyPrefix), token...), []byte{0, 1})
			holder, err := n.store.LoadAccount(origin)
			require.NoError(t, err)
			var actual [][]byte
			for _, role := range tc.installed {
				actual = append(actual, []byte(role))
			}
			raw, err := setup.codec.marshaller.Marshal(&esdt.ESDTRoles{Roles: actual})
			require.NoError(t, err)
			require.NoError(t, holder.(state.UserAccountHandler).SaveKeyValue(append([]byte(adminRolesKeyPrefix), token...), raw))
			require.NoError(t, n.store.SaveAccount(holder))
			_, err = n.store.Commit()
			require.NoError(t, err)
			before, journal := qualSP224State(t, n.store)
			view := lifecycleReadView{token: token, cebEpoch: 1, cebHash: ceb.hash,
				tokenType: uint32(core.Fungible), supplyOrigin: origin, supplyOriginShard: shard,
				activation: "Active", lifecycle: "SETUP"}
			err = verifyNativeFirstSupplyAdminFacts(setup, view, ceb.body)
			if tc.ok {
				require.NoError(t, err)
				// The same actual role pair is not an initial-supply prerequisite
				// once the legitimate lifecycle has advanced to OPEN.
				openView := view
				openView.lifecycle = "OPEN"
				require.ErrorIs(t, verifyNativeFirstSupplyAdminFacts(setup, openView, ceb.body), errSupplyAccounting)
			} else {
				require.ErrorIs(t, err, ErrSetupAdminState)
			}
			after, afterJournal := qualSP224State(t, n.store)
			require.Equal(t, before, after)
			require.Equal(t, journal, afterJournal)
		})
	}
}

package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// The role legs, native counter and supply-record writer are real. The
// action/current binding and price suppliers remain test scoped, as in the
// SP2-36 world. This is not a whole requalification or retirement admission.
func TestQualR24SP236CreatorRoleLegComposition(t *testing.T) {
	for _, family := range sp235Families {
		t.Run(family.String(), func(t *testing.T) {
			w := sp236New(t, family)
			quantity := byte(2)
			if uniqueNonceFamily(family) {
				quantity = 1
			}
			for i := 0; i < 3; i++ {
				w.applied(w.create([]byte{quantity}))
			}
			old, next := bytes.Clone(w.origin), bytes.Clone(w.successor)
			before := w.recordsSupply(t)
			_, legs := w.meta.open(w.handover(old, next, "creator transfer"))
			_, err := w.deliver(legs[0])
			require.NoError(t, err)
			roles := w.rolesOf(old)
			require.NotEmpty(t, roles)
			apply := func(label, fn string, addr, nonce []byte, previous, result, changes []string) {
				t.Helper()
				args := [][]byte{bytes.Clone(w.token)}
				for _, role := range changes {
					args = append(args, []byte(role))
				}
				id, effects := w.meta.open(AdminEffectRequest{Operation: "DRWAApplyTokenAdmin", Origin: w.meta.hash(label),
					TokenID: bytes.Clone(w.token), TokenType: []byte(sp236TypeNames[family]), Binding: "CURRENT_CEB", Epoch: 2,
					Payload: sp232Payload(fn, args...),
					Legs: []AdminEffectLeg{{Shard: w.shard, Target: addr,
						Predecessor: w.meta.stateHash(addr, w.rolesKey(), sp236RolesItem(previous...), w.nonceKey(), nonce),
						Result:      w.meta.stateHash(addr, w.rolesKey(), sp236RolesItem(result...), w.nonceKey(), nonce)}}})
				_, err := w.deliver(effects[0])
				require.NoError(t, err)
				require.NotEmpty(t, w.read(t, w.meta.appliedKey(id, 0)))
				require.Equal(t, result, w.rolesOf(addr))
			}
			// Keep the family-appropriate supply roles only. The historical
			// test fixture also holds AddQuantity on unique families; revoke
			// that fixture role from the predecessor, do not grant it anew.
			grant := []string{core.ESDTRoleNFTBurn}
			if !uniqueNonceFamily(family) {
				grant = append(grant, core.ESDTRoleNFTAddQuantity)
			}
			successorRoles := append([]string{core.ESDTRoleNFTCreate}, grant...)
			apply("grant successor", core.BuiltInFunctionSetESDTRole, next, []byte{3}, []string{core.ESDTRoleNFTCreate}, successorRoles, grant)
			apply("revoke former", core.BuiltInFunctionUnSetESDTRole, old, nil, roles, nil, roles)

			w.refresh(t)
			after := w.recordsSupply(t)
			require.Equal(t, next, after.origin)
			require.Equal(t, before.accounting, after.accounting)
			require.Equal(t, before.nonceRoot, after.nonceRoot)
			require.Equal(t, []byte{3}, w.item(next, w.nonceKey()))
			require.Empty(t, w.rolesOf(old))
			w.become(next)
			created := w.applied(w.create([]byte{quantity}))
			require.Equal(t, [][]byte{{4}}, created.ReturnData)
			w.totals(4*uint64(quantity), 4*uint64(quantity))
		})
	}
}

package systemSmartContracts

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// The authority and carry are explicitly test-scoped. The actual native
// metachain role record and shared mutation are exercised for all families.
func TestQualR24SP236ProtectedRoleRevocation(t *testing.T) {
	for _, family := range append([]string{core.FungibleESDT}, qualSP236Families...) {
		t.Run(family, func(t *testing.T) {
			e, context := qualSP234Contract(t, &publicClassifier{regulated: true}, family)
			role := core.ESDTRoleNFTBurn
			retained := core.ESDTRoleNFTCreate
			if family == core.FungibleESDT {
				role, retained = core.ESDTRoleLocalMint, core.ESDTRoleLocalBurn
			}
			roles := [][]byte{[]byte(role), []byte(retained)}
			token := qualSP234Record(t, e)
			token.SpecialRoles = []*ESDTRoles{{Address: bytes.Clone(qualSP236Creator), Roles: roles}}
			require.NoError(t, e.saveToken(qualSP234Token, token))
			admin := &qualSP234Admin{manager: qualSP234Manager}
			require.NoError(t, e.drwaManagerUnsetSpecialRole(admin, qualSP234Token, qualSP236Creator, [][]byte{[]byte(role)}))
			require.Equal(t, []string{retained}, qualSP236Roles(t, e)[string(qualSP236Creator)])
			require.Equal(t, "unSetSpecialRole", admin.operation)
			require.Equal(t, [][]byte{qualSP234Token, qualSP236Creator, []byte(role)}, admin.arguments)
			require.Equal(t, 1, admin.verified)
			require.Equal(t, 1, admin.carried)
			require.Empty(t, context.outputAccounts)
			require.Empty(t, context.logs)
			require.Equal(t, qualSP234Manager, qualSP234Record(t, e).OwnerAddress)
		})
	}
}

func TestQualR24SP236ProtectedRoleRevocationRefusals(t *testing.T) {
	for _, name := range []string{"no context", "no roles", "transfer role", "create role", "absent holder", "absent role", "carry fault", "verify fault"} {
		t.Run(name, func(t *testing.T) {
			e, context := qualSP236Contract(t, core.SemiFungibleESDT, true, core.ESDTRoleNFTBurn, core.ESDTRoleNFTAddQuantity)
			admin := &qualSP234Admin{manager: qualSP234Manager}
			var authority drwaManagerContext = admin
			holder := qualSP236Creator
			roles := [][]byte{[]byte(core.ESDTRoleNFTBurn)}
			fault := errors.New("selected test-scoped failure")
			switch name {
			case "no context":
				authority = nil
			case "no roles":
				roles = nil
			case "transfer role":
				roles = [][]byte{[]byte(core.ESDTRoleTransfer)}
			case "create role":
				roles = [][]byte{qualSP236Create}
			case "absent holder":
				holder = qualSP236Successor
			case "absent role":
				roles = [][]byte{[]byte(core.ESDTRoleLocalMint)}
			case "carry fault":
				admin.carryErr = fault
			case "verify fault":
				admin.verifyErr = fault
			}
			qualSP236Unchanged(t, e, context, name, func() error {
				return e.drwaManagerUnsetSpecialRole(authority, qualSP234Token, holder, roles)
			})
		})
	}
}

// B3: native transfer, grant and revoke are separate protected journal
// steps of one governed plan. The later requalification driver owns the
// complete acknowledged plan; this test binds a test-scoped context to each
// exact step, and checks the resulting native metachain record.
func TestQualR24SP236CreatorReplacementRoleComposition(t *testing.T) {
	for _, family := range qualSP236Families {
		t.Run(family, func(t *testing.T) {
			others := []string{core.ESDTRoleNFTBurn}
			if family != core.NonFungibleESDTv2 && family != core.DynamicNFTESDT {
				others = append(others, core.ESDTRoleNFTAddQuantity)
			}
			e, context := qualSP236Contract(t, family, true, others...)
			admin := &qualSP234Admin{manager: qualSP234Manager}
			roles := make([][]byte, len(others))
			for i, role := range others {
				roles[i] = []byte(role)
			}
			require.NoError(t, e.drwaManagerTransferNFTCreateRole(admin, qualSP234Token, qualSP236Creator, qualSP236Successor))
			require.NoError(t, e.drwaManagerSetSpecialRole(admin, qualSP234Token, qualSP236Successor, roles))
			require.NoError(t, e.drwaManagerUnsetSpecialRole(admin, qualSP234Token, qualSP236Creator, roles))
			expected := append([]string{core.ESDTRoleNFTCreate}, others...)
			require.Equal(t, map[string][]string{string(qualSP236Successor): expected}, qualSP236Roles(t, e))
			require.Equal(t, 3, admin.verified)
			require.Equal(t, 3, admin.carried)
			require.Empty(t, context.outputAccounts)
			require.Empty(t, context.logs)
			require.True(t, qualSP234Record(t, e).CanTransferNFTCreateRole)
		})
	}
}

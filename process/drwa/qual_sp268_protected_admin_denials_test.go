package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// P17/PROTECTED: the product binding for the pre-activation protected admin
// carrier admits exactly its two readiness effects. In particular, neither a
// raw limited-transfer/transfer-address effect nor an exact ESDTTransferRole
// assignment can borrow that carrier's native execution authority.
func TestQualSP268ProtectedAdminMutationProfileDenials(t *testing.T) {
	w := sp238DriversNew(t)
	s := w.shards[0]
	source, err := NewRegistrationBindingSource(
		s.store,
		&marshal.GogoProtoMarshalizer{},
		s.f.reader.accounts.args.Hasher,
		4096,
	)
	require.NoError(t, err)

	token := []byte(sp232Token)
	family := []byte(core.SemiFungibleESDT)
	holder := sp232Holder(0, 3)
	base := AdminEffect{
		Operation: "DRWAApplyTokenAdmin",
		Binding:   "PREPARED_CEB",
		Epoch:     1,
		TokenID:   token,
		TokenType: family,
	}

	for _, tc := range []struct {
		name, function string
		arguments      [][]byte
		target         []byte
	}{
		{"set limited transfer", core.BuiltInFunctionESDTSetLimitedTransfer, [][]byte{token}, core.SystemAccountAddress},
		{"unset limited transfer", core.BuiltInFunctionESDTUnSetLimitedTransfer, [][]byte{token}, core.SystemAccountAddress},
		{"add transfer-role address", vmcommon.BuiltInFunctionESDTTransferRoleAddAddress, [][]byte{token, holder}, core.SystemAccountAddress},
		{"delete transfer-role address", vmcommon.BuiltInFunctionESDTTransferRoleDeleteAddress, [][]byte{token, holder}, core.SystemAccountAddress},
		{"set transfer role", core.BuiltInFunctionSetESDTRole, [][]byte{token, []byte(core.ESDTRoleTransfer)}, holder},
		{"unset transfer role", core.BuiltInFunctionUnSetESDTRole, [][]byte{token, []byte(core.ESDTRoleTransfer)}, holder},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before, rootErr := s.store.RootHash()
			require.NoError(t, rootErr)
			beforeJournal := s.store.JournalLen()
			effect := base
			effect.Function = tc.function
			effect.Arguments = tc.arguments
			effect.Target = tc.target
			require.ErrorIs(t, source.VerifyAdminEffect(effect), ErrRegistrationBinding)
			after, rootErr := s.store.RootHash()
			require.NoError(t, rootErr)
			require.Equal(t, before, after)
			require.Equal(t, beforeJournal, s.store.JournalLen())
		})
	}

	for _, effect := range []AdminEffect{
		{
			Operation: "DRWAApplyTokenAdmin", Binding: "PREPARED_CEB", Epoch: 1,
			TokenID: token, TokenType: family, Function: core.ESDTSetTokenType,
			Arguments: [][]byte{token, family}, Target: core.SystemAccountAddress,
		},
		{
			Operation: "DRWAApplyTokenAdmin", Binding: "PREPARED_CEB", Epoch: 1,
			TokenID: token, TokenType: family, Function: vmcommon.BuiltInFunctionESDTUnSetBurnRoleForAll,
			Arguments: [][]byte{token}, Target: core.SystemAccountAddress,
		},
	} {
		require.NoError(t, source.VerifyAdminEffect(effect), effect.Function)
	}
}

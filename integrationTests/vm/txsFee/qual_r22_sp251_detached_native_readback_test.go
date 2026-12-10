package txsFee

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	"github.com/multiversx/mx-chain-go/integrationTests/vm"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/stretchr/testify/require"
)

// Observe the two native records in the same committed local ordinary
// execution snapshot. The paired role/metadata lifecycle fixture supplies
// the actual built-in effects and all eight ordinary token variants.
// Returned data is manipulated only as detached read data; no store or
// authority is changed by this check.
func r22SP251AssertDetachedRoleMetadata(t *testing.T, ctx *vm.VMTestContext, address, token []byte, nonce uint64,
	value *esdt.ESDigitalToken, expected, expectedRoot []byte) {
	t.Helper()
	loadRole := func() []byte {
		account, err := ctx.Accounts.GetExistingAccount(address)
		require.NoError(t, err)
		user := account.(state.UserAccountHandler)
		roleKey := append([]byte(core.ProtectedKeyPrefix+core.ESDTRoleIdentifier+core.ESDTKeyIdentifier), token...)
		raw, _, err := user.RetrieveValue(roleKey)
		if err != nil {
			require.ErrorIs(t, err, state.ErrNilTrie)
			require.Empty(t, raw)
		}
		return bytes.Clone(raw)
	}
	role := loadRole()
	journal := ctx.Accounts.JournalLen()
	before, err := ctx.Accounts.RootHash()
	require.NoError(t, err)
	require.Equal(t, expectedRoot, before)
	require.Zero(t, journal)

	// A consumer may edit its local decoded role report without changing
	// either the role record or the metadata read. Native role order and
	// bytes must be unchanged, including empty ordinary role sets.
	if len(role) != 0 {
		decoded := &esdt.ESDTRoles{}
		require.NoError(t, ctx.Marshalizer.Unmarshal(decoded, bytes.Clone(role)))
		decoded.Roles = append(decoded.Roles, []byte("detached-report-label"))
		report, err := ctx.Marshalizer.Marshal(decoded)
		require.NoError(t, err)
		require.NotEqual(t, role, report)
	}
	require.Equal(t, role, loadRole())
	reread, err := ctx.BlockchainHook.GetESDTToken(address, token, nonce)
	require.NoError(t, err)
	buf, err := ctx.Marshalizer.Marshal(reread)
	require.NoError(t, err)
	require.Equal(t, expected, buf)

	// Edit a detached decoded token read result. The ordinary native read
	// must remain stable for the same committed root, even after role
	// grant/revoke, metadata edits, distribution, and return.
	value.Value = new(big.Int).Add(value.Value, big.NewInt(1))
	value.Properties = append(bytes.Clone(value.Properties), 0x42)
	if value.TokenMetaData != nil {
		m := value.TokenMetaData
		m.Name = append(bytes.Clone(m.Name), 'x')
		m.Creator = append(bytes.Clone(m.Creator), 'y')
		m.Attributes = append(bytes.Clone(m.Attributes), 'z')
		m.Hash = append(bytes.Clone(m.Hash), 0x42)
		m.URIs = append(m.URIs, []byte("detached ordinary report"))
	}
	buf, err = ctx.Marshalizer.Marshal(value)
	require.NoError(t, err)
	require.NotEqual(t, expected, buf)
	reread, err = ctx.BlockchainHook.GetESDTToken(address, token, nonce)
	require.NoError(t, err)
	buf, err = ctx.Marshalizer.Marshal(reread)
	require.NoError(t, err)
	require.Equal(t, expected, buf)
	require.Equal(t, role, loadRole())
	after, err := ctx.Accounts.RootHash()
	require.NoError(t, err)
	require.Equal(t, expectedRoot, after)
	require.Equal(t, journal, ctx.Accounts.JournalLen())
}

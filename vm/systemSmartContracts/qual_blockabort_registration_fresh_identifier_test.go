package systemSmartContracts

import (
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/stretchr/testify/require"
)

// V3 D1/L2 precondition P3: a DRWA registration never classifies an
// identifier that already exists as an ordinary token. The identifier the
// registration would draw is first learned on a fresh fixture; on a second
// fixture with the same seed an ORDINARY token record (with supply) is
// planted at exactly that identifier. The registration must then draw a
// different identifier (native createNewTokenIdentifier skips existing ones),
// leave the ordinary record untouched, and write no registry member for it.
// Every regulated identifier is therefore new at its registration, with zero
// supply and no role (TestQualDRWANativeRegistrationFamilies), so no ordinary
// holder balance can predate its classification.
func TestQualV3RegistrationNeverClassifiesAnExistingOrdinaryIdentifier(t *testing.T) {
	e, ctx, _, r, _, request := qualNativeRegistration(t)
	require.NoError(t, e.registerDRWAToken(r, request))
	require.Len(t, ctx.output, 1)
	drawn := append([]byte(nil), ctx.output[0]...)

	e, ctx, s, r, _, request := qualNativeRegistration(t)
	ordinary := &ESDTDataV2{OwnerAddress: make([]byte, 32), TokenName: []byte("Ordinary"), TickerName: request.ticker,
		TokenType: []byte(core.FungibleESDT), MintedValue: big.NewInt(1000), BurntValue: big.NewInt(0), Mintable: true}
	encoded, err := e.marshalizer.Marshal(ordinary)
	require.NoError(t, err)
	account, err := s.LoadAccount(core.ESDTSCAddress)
	require.NoError(t, err)
	require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue(drawn, encoded))
	require.NoError(t, s.SaveAccount(account))
	_, err = s.Commit()
	require.NoError(t, err)

	require.NoError(t, e.registerDRWAToken(r, request))
	require.Len(t, ctx.output, 1)
	registered := ctx.output[0]
	require.NotEqual(t, drawn, registered, "an existing ordinary identifier is never the registered one")
	require.Equal(t, encoded, qualNativeRegistrationValue(t, s, core.ESDTSCAddress, drawn), "the ordinary record is unchanged")
	require.Empty(t, qualNativeRegistrationValue(t, s, core.SystemAccountAddress,
		append([]byte(core.ProtectedKeyPrefix+"DRWA@registry@member@"), drawn...)), "the ordinary identifier is not a registry member")
	require.Equal(t, []byte{1}, qualNativeRegistrationValue(t, s, core.SystemAccountAddress,
		append([]byte(core.ProtectedKeyPrefix+"DRWA@registry@member@"), registered...)))
	native := &ESDTDataV2{}
	require.NoError(t, e.marshalizer.Unmarshal(native, qualNativeRegistrationValue(t, s, core.ESDTSCAddress, registered)))
	require.Zero(t, native.MintedValue.Sign())
	require.Empty(t, native.SpecialRoles)
	require.False(t, native.Mintable)
}

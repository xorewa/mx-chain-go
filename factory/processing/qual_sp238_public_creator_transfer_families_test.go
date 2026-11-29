package processing

import (
	"encoding/hex"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/testscommon/drwaBuilders"
)

// Owner decision 98: "The decision: the creation profile for six token
// families : A; (a) Genesis-committed appointment." - the six families that
// have a creator role are created with canTransferNFTCreateRole=true, as the
// property the PROTECTED creator replacement keys on. This test shows what
// that decision must not open: on a factory-built metachain, a token of EACH
// of the six families, registered by its transaction, refuses the PUBLIC
// transferNFTCreateRole - sent by the token's issuer as an ordinary
// transaction - with the public-call denial, and nothing of the token's
// records changes.
//
// BEFORE OPEN ONLY: the token is registered and not activated. The same call
// after OPEN is NOT shown here - this world has no activation yet; the denial
// is by the token's membership of the registry, which activation does not
// remove, but that is a reading, not this test's measurement.
func TestQualSP238ThePublicCreateRoleTransferIsRefusedForARegisteredTokenOfEachOfTheSixFamilies(t *testing.T) {
	for _, family := range []string{core.NonFungibleESDTv2, core.SemiFungibleESDT, core.MetaESDT,
		core.DynamicNFTESDT, core.DynamicSFTESDT, core.DynamicMetaESDT} {
		t.Run(family, func(t *testing.T) {
			r := qualSP238RegisteringNew(t, family)
			last, err, seen := r.send(0, r.intentCall())
			require.NoError(t, err)
			require.Equal(t, 0, last)
			last, err, seen = r.send(1000, r.registrationCall())
			require.NoError(t, err)
			require.Equal(t, 0, last)
			token := ""
			for _, line := range seen {
				require.False(t, strings.HasPrefix(line, "signalError|"), "the registration is accepted: %q", line)
				if strings.HasPrefix(line, "upgradeProperties|") {
					token = strings.Split(line, "|")[1]
				}
			}
			require.Regexp(t, "^TOKEN-[0-9a-f]{6}$", token, "%q", seen)
			require.Equal(t, drwaBuilders.U64(1), r.value("DRWA@registry@count"))
			association := r.value("DRWA@registration@token@" + token)
			activation := r.value("DRWA@registration@activation@" + token)
			require.Equal(t, drwaBuilders.Frame([]byte(token), r.intentID, []byte("BootstrapDeny")), activation, "registered, not activated")

			// The public call, from the issuer, naming itself and a successor.
			successor := strings.Repeat("22", 32)
			last, err, seen = r.send(0, "transferNFTCreateRole@"+hex.EncodeToString([]byte(token))+"@"+hex.EncodeToString(r.issuer)+"@"+successor)
			require.NoError(t, err, "an ordinary failed transaction, not a processing error")
			require.Equal(t, 0, last)
			denied := false
			for _, line := range seen {
				if strings.HasPrefix(line, "signalError|") && strings.HasSuffix(line, "|DRWA public operation denied") {
					denied = true
				}
				require.False(t, strings.HasPrefix(line, "ESDTNFTCreateRoleTransfer"), "no role transfer is sent: %q", line)
			}
			require.True(t, denied, "the public-call denial: %q", seen)
			require.Equal(t, association, r.value("DRWA@registration@token@"+token))
			require.Equal(t, activation, r.value("DRWA@registration@activation@"+token))
			require.Equal(t, drwaBuilders.U64(1), r.value("DRWA@registry@count"))
		})
	}
}

package systemSmartContracts

import (
	"fmt"
	"math/big"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
)

// All three native read-only views must agree on a valid ordinary token
// record. The existing cleanup flag controls the ordinary default; it does
// not change the recorded family or owner.
func TestQualSP233Z7OrdinaryNativeRoleReadback(t *testing.T) {
	families := []string{core.FungibleESDT, core.NonFungibleESDTv2, core.SemiFungibleESDT, core.MetaESDT,
		core.DynamicNFTESDT, core.DynamicSFTESDT, core.DynamicMetaESDT}
	for _, family := range families {
		for _, cleanup := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/cleanup_%t", family, cleanup), func(t *testing.T) {
				e, _, accounts, _, _, _ := qualNativeRegistration(t)
				flags := e.enableEpochsHandler.(*enableEpochsHandlerMock.EnableEpochsHandlerStub)
				flags.RemoveActiveFlags(common.ESDTMetadataContinuousCleanupFlag)
				if cleanup {
					flags.AddActiveFlags(common.ESDTMetadataContinuousCleanupFlag)
				}
				owner := []byte(strings.Repeat("o", 32))
				id, token, err := e.createNewToken(owner, []byte("OrdinaryToken"), []byte("ORDIN"),
					big.NewInt(0), 0, nil, []byte(family))
				require.NoError(t, err)
				raw, err := e.marshalizer.Marshal(token)
				require.NoError(t, err)
				account, err := accounts.GetExistingAccount(core.ESDTSCAddress)
				require.NoError(t, err)
				user := account.(state.UserAccountHandler)
				require.NoError(t, user.SaveKeyValue(id, raw))
				require.NoError(t, accounts.SaveAccount(user))

				reader, err := NewDRWABurnRoleReader(accounts, e.marshalizer)
				require.NoError(t, err)
				observedFamily, err := reader.TokenFamily(id)
				require.NoError(t, err)
				require.Equal(t, family, string(observedFamily))
				record, err := reader.TokenAdminRecord(id)
				require.NoError(t, err)
				require.Equal(t, owner, record.Owner)
				require.Equal(t, []byte(family), record.TokenType)
				fromRecord := false
				for _, holder := range record.Roles {
					for _, role := range holder.Roles {
						if string(role) == vmcommon.ESDTRoleBurnForAll {
							fromRecord = true
						}
					}
				}
				got, err := reader.HasBurnForAllRole(id)
				require.NoError(t, err)
				require.Equal(t, cleanup, fromRecord)
				require.Equal(t, cleanup, got)
			})
		}
	}
}

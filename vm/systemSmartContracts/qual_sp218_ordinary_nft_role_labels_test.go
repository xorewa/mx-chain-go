package systemSmartContracts

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// Check the stock enumeration of role names at its native flag boundaries.
// This is the detached ordinary label classifier, with no token or state mutation.
func TestQualSP218OrdinaryNFTRoleLabels(t *testing.T) {
	always := []string{core.ESDTRoleNFTBurn, core.ESDTRoleNFTCreate}
	transfer := []string{core.ESDTRoleTransfer, core.ESDTRoleNFTUpdateAttributes, core.ESDTRoleNFTAddURI}
	dynamic := []string{core.ESDTRoleSetNewURI, core.ESDTRoleModifyCreator, core.ESDTRoleModifyRoyalties, core.ESDTRoleNFTRecreate, core.ESDTRoleNFTUpdate}
	for _, tt := range []struct {
		name              string
		flags             []core.EnableEpochFlag
		transfer, dynamic bool
	}{
		{name: "stock initial"},
		{name: "stock transfer labels", flags: []core.EnableEpochFlag{common.ESDTTransferRoleFlag}, transfer: true},
		{name: "stock dynamic labels", flags: []core.EnableEpochFlag{common.DynamicESDTFlag}, dynamic: true},
		{name: "stock both labels", flags: []core.EnableEpochFlag{common.ESDTTransferRoleFlag, common.DynamicESDTFlag}, transfer: true, dynamic: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			contract := &esdt{enableEpochsHandler: enableEpochsHandlerMock.NewEnableEpochsHandlerStub(tt.flags...)}
			require.ErrorIs(t, contract.isSpecialRoleValidForNonFungible("ordinary-unrecognized-label"), vm.ErrInvalidArgument)
			for _, role := range always {
				require.NoError(t, contract.isSpecialRoleValidForNonFungible(role), role)
			}
			for _, group := range []struct {
				roles   []string
				enabled bool
			}{{transfer, tt.transfer}, {dynamic, tt.dynamic}} {
				for _, role := range group.roles {
					if group.enabled {
						require.NoError(t, contract.isSpecialRoleValidForNonFungible(role), role)
					} else {
						require.ErrorIs(t, contract.isSpecialRoleValidForNonFungible(role), vm.ErrInvalidArgument, role)
					}
				}
			}
		})
	}
}

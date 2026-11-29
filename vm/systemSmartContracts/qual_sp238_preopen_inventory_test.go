package systemSmartContracts

import (
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// SP2-38, owner decision 74 (decision 2): the ESDT system contract's part of
// the metachain's pre-OPEN inventory. Every function the contract dispatches,
// read from its own source and pinned: a function added to the dispatch fails
// this test until it is classified. For a REGISTERED (regulated) token:
//
//   - "denied": the function acts on an existing token and the public-call
//     classification refuses it for a regulated token before the contract
//     runs (drwaPublicTokenMutation; "DRWA public operation denied"), so it
//     can open nothing for one;
//   - "creates": the function creates a new, ordinary token; it names no
//     existing token;
//   - "reads": the function writes nothing;
//   - "contract": the function acts on the contract's own configuration.
//
// The regulated token's own operations are the lease-bound functions and the
// drivers (process/drwa TestQualSP238MetachainPreOpenInventory).
func TestQualSP238SystemContractFunctionsForARegisteredToken(t *testing.T) {
	classes := map[string]string{
		"issue": "creates", "issueSemiFungible": "creates", "issueNonFungible": "creates", "registerMetaESDT": "creates",
		"registerAndSetAllRoles": "creates", "registerDynamic": "creates", "registerAndSetAllRolesDynamic": "creates",
		"getTokenProperties": "reads", "getSpecialRoles": "reads", "getAllAddressesAndRoles": "reads", "getContractConfig": "reads",
		"claim": "contract", "configChange": "contract",
		core.BuiltInFunctionESDTBurn: "denied", "mint": "denied", "freeze": "denied", "unFreeze": "denied", "wipe": "denied",
		"pause": "denied", "unPause": "denied", "freezeSingleNFT": "denied", "unFreezeSingleNFT": "denied", "wipeSingleNFT": "denied",
		"controlChanges": "denied", "transferOwnership": "denied", "setSpecialRole": "denied", "unSetSpecialRole": "denied",
		"transferNFTCreateRole": "denied", "stopNFTCreate": "denied", "changeToMultiShardCreate": "denied",
		"setBurnRoleGlobally": "denied", "unsetBurnRoleGlobally": "denied", "sendAllTransferRoleAddresses": "denied",
		"updateTokenID": "denied", "changeToDynamic": "denied", "changeSFTToMetaESDT": "denied",
	}

	// The dispatch, from the contract's source.
	raw, err := os.ReadFile("esdt.go")
	require.NoError(t, err)
	source := string(raw)
	start := strings.Index(source, "func (e *esdt) execute(")
	require.Positive(t, start)
	body := source[start:]
	body = body[:strings.Index(body, "\n}\n")]
	// The deployment's init is answered before the switch and names no token.
	require.Contains(t, body, "if args.Function == core.SCDeployInitFunctionName {")
	names := map[string]string{`core.BuiltInFunctionESDTBurn`: core.BuiltInFunctionESDTBurn}
	var dispatched []string
	for _, match := range regexp.MustCompile(`(?m)^\tcase (.+):$`).FindAllStringSubmatch(body, -1) {
		for _, label := range strings.Split(match[1], ",") {
			label = strings.TrimSpace(label)
			if strings.HasPrefix(label, `"`) {
				dispatched = append(dispatched, strings.Trim(label, `"`))
				continue
			}
			name, known := names[label]
			require.True(t, known, "the dispatch has a case this test cannot name: %s", label)
			dispatched = append(dispatched, name)
		}
	}
	sort.Strings(dispatched)
	var classified []string
	for name := range classes {
		classified = append(classified, name)
	}
	sort.Strings(classified)
	require.Equal(t, classified, dispatched, "the contract's dispatch and the inventory differ")
	require.Len(t, dispatched, 36)

	// The classification the product applies: exactly the "denied" functions.
	denied := 0
	for name, class := range classes {
		require.Equal(t, class == "denied", drwaPublicTokenMutation(name), name)
		if class == "denied" {
			denied++
		}
	}
	require.Equal(t, 23, denied)
}

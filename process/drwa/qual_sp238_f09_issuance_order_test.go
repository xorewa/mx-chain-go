package drwa

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// F09 (Part A L3131-3134): "Initial protected mint/create credits only the
// designated supply origin. During SETUP, holder forward transfer remains
// denied. Complete setup readiness, sealing and OPEN before a separate
// ordinary DRWA transfer can deliver units to an investor … Issuance and
// investor delivery are separate operations."
//
// This row's side of F09 is the refusal: on this line NO protected supply
// operation is installed, so no unit of a regulated token can be created on
// any shard, before or after OPEN. The operation is SP2-49's; its interface
// already exists in this package and is named here:
//
//	newSupplyNativeOperation(args, name)   // supplyNativeOperation.go
//	  for ESDTLocalMint, ESDTLocalBurn, ESDTNFTCreate, ESDTNFTAddQuantity,
//	  ESDTNFTBurn — the protected single-origin supply path
//	newRouteNativeOperation(args, name, …) // routeAdmission.go
//	  the protected transfer route an investor delivery needs
//
// The consumer stays refused until they are installed: every native token
// function is refused for a regulated token on a product shard node (Lane S,
// factory/processing TestQualSP238SPreOpenShardOperationInventory), and this
// test pins that no product code constructs either operation. The day a row
// installs one, this test fails and F09's order — first credit to the origin
// only, then seal and OPEN, then delivery — must be shown with it.
func TestQualSP238F09NoProtectedSupplyOrRouteOperationIsInstalled(t *testing.T) {
	construct := regexp.MustCompile(`\bnew(Supply|Route)NativeOperation\(`)
	define := regexp.MustCompile(`^func new(Supply|Route)NativeOperation\(`)
	var calls, definitions []string
	for _, directory := range []string{".", "../../factory/processing", "../../factory/vm", "../../vm/factory", "../../process/factory/shard",
		"../../process/factory/metachain", "../../process/smartContract/builtInFunctions", "../../genesis/process", "../../node"} {
		files, err := filepath.Glob(filepath.Join(directory, "*.go"))
		require.NoError(t, err)
		for _, file := range files {
			if strings.HasSuffix(file, "_test.go") {
				continue
			}
			raw, readErr := os.ReadFile(file)
			require.NoError(t, readErr)
			for _, line := range strings.Split(string(raw), "\n") {
				if define.MatchString(line) {
					definitions = append(definitions, filepath.Base(file))
					continue
				}
				if construct.MatchString(line) && !strings.HasPrefix(strings.TrimSpace(line), "//") {
					calls = append(calls, file+": "+strings.TrimSpace(line))
				}
			}
		}
	}
	require.ElementsMatch(t, []string{"supplyNativeOperation.go", "routeAdmission.go"}, definitions, "the two interfaces exist and are named above")
	require.Empty(t, calls, "no product code constructs a protected supply or route operation")
}

package processing

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/vm"
)

// The smart-contract processors return an error that is vm.ErrDRWAExecution
// as an error instead of turning it into a failed transaction (three places
// in version 1, four in version 2). That is neutral on a node that does not
// enforce DRWA only while nothing on such a node produces that error; the
// list of its producers and their guards is in the lane's record
// (SP2_23_UPSTREAM_FILES_INSIDE_BOUNDARY.md).
//
// This test is the behaviour side of that list on the metachain route: a
// metachain node WITHOUT DRWA - the installed system VM, the smart-contract
// processor, the metachain transaction processor, the pool and the
// preprocessor - processes miniblocks of calls that fail in different ways
// (an endpoint the contract does not have, the reserved DRWA names, which are
// unknown names there, an issue with too few arguments, a built-in function
// name, calls with value). Every miniblock is processed to its end with no
// processor error, and nothing the sender sees names the DRWA execution
// error. If a producer of that error became reachable on such a node through
// this route, the miniblock would stop with it.
//
// Limit: it drives the route, not each of the seven statements by name; the
// deploy statement is not reachable on the metachain route.
func TestQualSP223OrdinaryMetachainNodeNeverReturnsTheDRWAExecutionError(t *testing.T) {
	batches := map[string][]string{
		"unknown endpoints":       {"unknownEndpoint@01", "anotherUnknown", "unknownEndpoint@01@02@03"},
		"reserved DRWA names":     {"DRWARegisterToken@01@02", "DRWARegisterBootstrapIntent@01@02", "DRWAActivate@01@02@03"},
		"issue, too few":          {"issue@01", "issueSemiFungible@01", "registerMetaESDT@01"},
		"built-in function names": {"ESDTTransfer@414141@01", "ESDTNFTTransfer@414141@01@01@00", "MultiESDTNFTTransfer@00@01"},
		"management calls":        {"setSpecialRole@414141@00@01", "pause@414141", "transferOwnership@414141@00", "wipe@414141@00"},
		"mixed":                   {"unknownEndpoint@01", "issue@01", "DRWARegisterToken@01@02", "ESDTTransfer@414141@01"},
	}
	for name, calls := range batches {
		for _, value := range []int64{0, 5} {
			w := qualSP223Denial(t, false)
			last, err := w.process(w.miniBlock(t, value, calls...))
			require.NoError(t, err, "%s, value %d", name, value)
			require.NotErrorIs(t, err, vm.ErrDRWAExecution)
			require.Equal(t, len(calls)-1, last, "%s, value %d: every transaction of the miniblock is processed", name, value)
			for _, seen := range w.outcome(t) {
				require.False(t, strings.Contains(seen, vm.ErrDRWAExecution.Error()), "%s, value %d: %s", name, value, seen)
			}
		}
	}
}

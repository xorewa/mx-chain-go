package processing

import (
	"encoding/hex"
	"testing"

	"github.com/multiversx/mx-chain-vm-common-go/parsers"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/vm"
)

// qualC2UnregisteredActivationCall is the signed activation original of a
// token that is not registered on the node (FRESH-abcdef), which the factory
// lease, receipt and relayed-original tests send: the experimental call in
// its four-argument form,
// DRWAActivateProgram(token_id, genesis_ceb, certificates, materials_frame)
// (owner entry 349, superseding the three-argument form of entry 62).
var qualC2UnregisteredActivationCall = vm.DRWAActivationFunction + "@" + hex.EncodeToString([]byte("FRESH-abcdef")) + "@01@02@03"

func TestQualC2UnregisteredActivationFixtureIsTheFourArgumentCall(t *testing.T) {
	function, arguments, err := parsers.NewCallArgsParser().ParseData(qualC2UnregisteredActivationCall)
	require.NoError(t, err)
	require.Equal(t, vm.DRWAActivationFunction, function)
	require.Len(t, arguments, 4, "token_id, genesis_ceb, certificates, materials_frame")
	require.Equal(t, []byte("FRESH-abcdef"), arguments[0])
}

package transaction_test

import (
	"testing"

	"github.com/multiversx/mx-chain-vm-common-go/parsers"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/vm"
)

// The lease-bound original the SP2-23 authentication and observation tests
// sign: the experimental activation call in its four-argument form,
// DRWAActivateProgram(token_id, genesis_ceb, certificates, materials_frame)
// (owner entry 349, superseding the three-argument form of entry 62). The
// altered form differs from it only in its last argument.
const (
	qualSP223ActivationCall        = "DRWAActivateProgram@00@01@02@03"
	qualSP223ActivationCallAltered = "DRWAActivateProgram@00@01@02@04"
)

func TestQualC2LeaseOriginalFixtureIsTheFourArgumentActivationCall(t *testing.T) {
	parser := parsers.NewCallArgsParser()
	function, arguments, err := parser.ParseData(qualSP223ActivationCall)
	require.NoError(t, err)
	require.Equal(t, vm.DRWAActivationFunction, function)
	require.Len(t, arguments, 4, "token_id, genesis_ceb, certificates, materials_frame")
	altered, alteredArguments, err := parser.ParseData(qualSP223ActivationCallAltered)
	require.NoError(t, err)
	require.Equal(t, function, altered)
	require.Len(t, alteredArguments, 4)
	require.Equal(t, arguments[:3], alteredArguments[:3])
	require.NotEqual(t, arguments[3], alteredArguments[3])
}

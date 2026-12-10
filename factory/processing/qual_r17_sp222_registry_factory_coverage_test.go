package processing_test

import (
	"testing"

	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/stretchr/testify/require"
)

func TestQualR17SP222RegistryFactoryRefusesAbsentCap(t *testing.T) {
	fault, build := lanetCovDeployedFactory(t, false)
	fault("registry cap absent")
	require.ErrorIs(t, build(), drwa.ErrInvalidRegistryDelta)
}

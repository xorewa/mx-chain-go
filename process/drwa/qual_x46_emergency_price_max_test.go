package drwa

import (
	"math"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestX46EmergencyDestinationMaximumMustFitPrepaidPrice(t *testing.T) {
	price := CarrierPrice{Destination: 1 << 20}
	work := EmergencyIngressWork{Base: 1, PerByte: 1, MaxInput: 4096, MaxEvidence: 1 << 20}
	require.False(t, emergencyDestinationWorkFits(work, price), "the previously admitted cap overspends the destination partition")
	work.MaxEvidence = 4096
	require.True(t, emergencyDestinationWorkFits(work, price))
	work.Base = 0
	require.False(t, emergencyDestinationWorkFits(work, price))
	work.Base, work.PerByte = 1, math.MaxUint64
	require.False(t, emergencyDestinationWorkFits(work, price), "overflow cannot grant a route")
}

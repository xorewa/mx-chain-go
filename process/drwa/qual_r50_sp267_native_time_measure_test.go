package drwa

import (
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// Component timing only, using the existing T42 native evaluated-header owner
// and SP2-53 synthetic clock/bounds. No operation is armed, no source grant
// or debit is produced, no class/network bound is inferred. The four class
// names share this calculation; class-specific lifetime resolution is absent.
func TestQualR50SP267NativeTimeComponentMeasurement(t *testing.T) {
	meta, _ := qualT42Hook(t, qualRegistrationStore(t, 0), core.MetachainShardId, true)
	source, _ := qualT42Hook(t, qualRegistrationStore(t, 0), 1, true)
	arm, endArm := qualT42Install(t, meta, core.MetachainShardId, 105)
	defer endArm()
	atSource, endSource := qualT42Install(t, source, 1, 106)
	defer endSource()
	window := &governedActionWindow{proposedAt: 100, earliest: 105, validUntil: 120}
	bounds := projectionLifetimeBounds{networkMax: 20, classMin: 5, classMax: 7}
	armTime, err := arm.Milliseconds()
	require.NoError(t, err)
	sourceTime, err := atSource.Milliseconds()
	require.NoError(t, err)
	const samples = 100
	var expiryWork, sourceWork time.Duration
	for range samples {
		start := time.Now()
		expiry, err := window.projectionExpiryForClass(arm, bounds, nil)
		expiryWork += time.Since(start)
		require.NoError(t, err)
		require.Equal(t, armTime+bounds.classMax, expiry)
		start = time.Now()
		before, err := sourceProjectionBeforeExpiry(atSource, 1, expiry)
		sourceWork += time.Since(start)
		require.NoError(t, err)
		require.True(t, before)
	}
	t.Logf("F06-1 component only: %d calls; elapsed expiry=%s source comparison=%s; evaluated synthetic arm=%d source=%d; no real operation interval",
		samples, expiryWork, sourceWork, armTime, sourceTime)
}

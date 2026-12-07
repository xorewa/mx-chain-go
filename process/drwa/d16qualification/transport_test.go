package d16qualification

import (
	"bytes"
	"strings"
	"testing"
	"time"

	logger "github.com/multiversx/mx-chain-logger-go"
	"github.com/stretchr/testify/require"
)

// Detached public DTOs and the exact pinned formatter; no file logger, state,
// global observer, native startup, or actual log collection is invoked.
func TestQualD16OrdinaryRoleLogTransport(t *testing.T) {
	binding := Binding{Role: "observer2"}
	at := time.UnixMilli(1720000000123)
	early := OriginalStore(binding, at, 0)
	pre := PreGenesis(binding, at.Add(time.Second), make([]byte, 32), 0)
	canonical := CanonicalGenesis(binding, at.Add(2*time.Second), bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32))
	post := PostStartup(binding, at.Add(3*time.Second), ChainTuple{}, ChainTuple{})
	var expected bytes.Buffer
	for _, o := range []Observation{early, pre, canonical, post} {
		require.NoError(t, Write(&expected, o))
	}
	route := NewTransport(early)
	require.NotNil(t, route)
	// The retained payload is already encoded, not a shared mutable DTO.
	*early.OriginalEntries.Count = 1
	require.True(t, route.OriginalStoreEmptyFor(binding, pre.ObservedUnixMS))

	var output bytes.Buffer
	subject := logger.NewLogOutputSubject()
	require.NoError(t, subject.AddObserver(&output, &logger.PlainFormatter{}))
	log := logger.NewLogger("ordinary", logger.LogInfo, subject)
	require.Empty(t, output.String())
	var ordinary *Transport
	require.False(t, ordinary.OriginalStoreEmptyFor(binding, pre.ObservedUnixMS))
	ordinary.Attach(log)
	ordinary.Observe(pre)
	route.Attach(nil)
	require.Empty(t, output.String())
	route.Observe(pre) // no later-phase buffer before existing attachment
	require.Empty(t, output.String())
	route.Attach(log)
	require.True(t, route.OriginalStoreEmptyFor(binding, pre.ObservedUnixMS))
	route.Attach(log) // repeated lifecycle association does not repeat evidence
	route.Observe(pre)
	route.Observe(canonical)
	route.Observe(post)

	var actual bytes.Buffer
	for _, formatted := range strings.Split(strings.TrimSuffix(output.String(), "\n"), "\n") {
		_, payload, ok := strings.Cut(formatted, Prefix)
		require.True(t, ok)
		actual.WriteString(Prefix + strings.TrimSuffix(payload, " ") + "\n")
	}
	require.Equal(t, expected.String(), actual.String())
}

// A diagnostic timestamp is captured by the original owner and stays a
// detached evidence field. No default clock is available on other transports.
func TestQualR24DiagnosticSampleIsolation(t *testing.T) {
	binding := Binding{Role: "observer2"}
	at := time.UnixMilli(1720000000123)
	early := OriginalStore(binding, at, 0)
	var absent *Transport
	without := NewTransport(early)
	unavailable := NewTransportWithDiagnosticSample(early, func() ObservationInstant { return nil })
	for _, route := range []*Transport{absent, without, unavailable} {
		route.CaptureDiagnostic(func(ObservationInstant) { t.Fatal("unavailable sampler published a diagnostic") })
	}
	captures := 0
	route := NewTransportWithDiagnosticSample(early, func() ObservationInstant {
		captures++
		return at.Add(time.Second)
	})
	route.CaptureDiagnostic(nil)
	require.Zero(t, captures)
	observations := 0
	route.CaptureDiagnostic(func(stamp ObservationInstant) {
		observations++
		o := PreGenesis(binding, stamp, make([]byte, 32), 0)
		require.Equal(t, at.Add(time.Second).UnixMilli(), o.ObservedUnixMS)
		require.True(t, route.OriginalStoreEmptyFor(binding, o.ObservedUnixMS))
	})
	require.Equal(t, 1, captures)
	require.Equal(t, 1, observations)
}

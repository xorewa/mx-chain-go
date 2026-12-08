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

// The diagnostic transport may publish an observation without establishing an
// empty original store. Only the exact acquisition and binding establish that
// fact; an unavailable or non-empty count remains evidence of no such claim.
func TestQualD16OrdinaryTransportOriginalStoreRefusals(t *testing.T) {
	binding := fixtureBinding(t, "observer1")
	at := time.UnixMilli(1720000000000)
	for _, tc := range []struct {
		name   string
		change func(*Observation)
	}{
		{"wrong schema", func(o *Observation) { o.Schema = "fixture_wrong_schema" }},
		{"wrong phase", func(o *Observation) { o.Phase = "fixture_wrong_phase" }},
		{"absent entries", func(o *Observation) { o.OriginalEntries = nil }},
		{"unavailable count", func(o *Observation) { o.OriginalEntries.Availability = "unavailable" }},
		{"absent count", func(o *Observation) { o.OriginalEntries.Count = nil }},
		{"nonempty count", func(o *Observation) { *o.OriginalEntries.Count = 1 }},
		{"absent presence", func(o *Observation) { o.OriginalEntries.Present = nil }},
		{"positive presence", func(o *Observation) { *o.OriginalEntries.Present = true }},
		{"absent observation time", func(o *Observation) { o.ObservedUnixMS = 0 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := OriginalStore(binding, at, 0)
			tc.change(&o)
			route := NewTransport(o)
			require.NotNil(t, route)
			require.False(t, route.OriginalStoreEmptyFor(binding, at.UnixMilli()))
			var direct, logged bytes.Buffer
			require.NoError(t, Write(&direct, o))
			subject := logger.NewLogOutputSubject()
			require.NoError(t, subject.AddObserver(&logged, &logger.PlainFormatter{}))
			route.Attach(logger.NewLogger("ordinary", logger.LogInfo, subject))
			_, payload, ok := strings.Cut(logged.String(), Prefix)
			require.True(t, ok)
			require.Equal(t, direct.String(), Prefix+strings.TrimSpace(payload)+"\n")
		})
	}
	route := NewTransport(OriginalStore(binding, at, 0))
	require.True(t, route.OriginalStoreEmptyFor(binding, at.UnixMilli()))
	different := binding
	different.Role = "observer2"
	require.False(t, route.OriginalStoreEmptyFor(different, at.UnixMilli()))
	require.False(t, route.OriginalStoreEmptyFor(binding, at.Add(-time.Millisecond).UnixMilli()))
}

package d16qualification

import (
	"bytes"
	"strings"
	"testing"
	"time"

	logger "github.com/multiversx/mx-chain-logger-go"
	"github.com/stretchr/testify/require"
)

func TestQualX59R52ObserveRequiresAttachmentAndUsesOrdinaryLogger(t *testing.T) {
	binding := Binding{Role: "observer1"}
	at := time.UnixMilli(1720000000123)
	early := OriginalStore(binding, at, 0)
	later := PreGenesis(binding, at.Add(time.Second), make([]byte, 32), 0)
	var absent *Transport
	require.NotPanics(t, func() { absent.Observe(later) })

	route := NewTransport(early)
	var observed int
	route.SetReceiptSink(func(string) error { observed++; return nil })
	route.Observe(later)
	require.Zero(t, observed, "unattached transport must not publish a receipt")

	var output bytes.Buffer
	subject := logger.NewLogOutputSubject()
	require.NoError(t, subject.AddObserver(&output, &logger.PlainFormatter{}))
	log := logger.NewLogger("ordinary", logger.LogInfo, subject)
	ordinary := NewTransport(early)
	require.NoError(t, ordinary.Attach(log))
	before := output.String()
	ordinary.Observe(later)
	want, err := message(later)
	require.NoError(t, err)
	require.NotEqual(t, before, output.String())
	require.Equal(t, 1, strings.Count(output.String(), want), "later observation must be logged exactly once")
}

package d16qualification

import (
	"errors"
	"testing"
	"time"

	logger "github.com/multiversx/mx-chain-logger-go"
	"github.com/stretchr/testify/require"
)

func TestQualX59R8ReceiptTracksExactLoggedObservations(t *testing.T) {
	binding := Binding{Role: "observer1"}
	when := time.UnixMilli(1720000000123)
	early := OriginalStore(binding, when, 0)
	later := PreGenesis(binding, when.Add(time.Second), make([]byte, 32), 0)
	transport := NewTransport(early)
	var absent *Transport
	absent.SetReceiptSink(func(string) error { t.Fatal("nil transport installed a sink"); return nil })
	var received []string
	transport.SetReceiptSink(func(line string) error {
		received = append(received, line)
		return nil
	})
	subject := logger.NewLogOutputSubject()
	log := logger.NewLogger("receipt-test", logger.LogInfo, subject)
	require.NoError(t, transport.Attach(log))
	transport.SetReceiptSink(func(string) error { t.Fatal("attached transport replaced its sink"); return nil })
	transport.Observe(later)
	wantEarly, err := message(early)
	require.NoError(t, err)
	wantLater, err := message(later)
	require.NoError(t, err)
	require.Equal(t, []string{wantEarly, wantLater}, received)
	require.NoError(t, transport.Attach(log))
	require.Len(t, received, 2)
}

func TestQualX59R8MissingReceiptRefusesFirstAttachment(t *testing.T) {
	transport := NewTransport(OriginalStore(Binding{Role: "observer1"}, time.Unix(1, 0), 0))
	want := errors.New("receipt socket absent")
	transport.SetReceiptSink(func(string) error { return want })
	log := logger.NewLogger("receipt-test", logger.LogInfo, logger.NewLogOutputSubject())
	require.ErrorIs(t, transport.Attach(log), want)
	require.ErrorIs(t, transport.Attach(log), want)
}

package d16qualification

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type ordinaryDiagnosticWriter struct{ err error }

func (w ordinaryDiagnosticWriter) Write(p []byte) (int, error) { return 0, w.err }

func TestQualD16OrdinaryDiagnosticOutputAvailability(t *testing.T) {
	receipt := OriginalStore(fixtureBinding(t, "observer1"), time.UnixMilli(1720000000000), 0)
	require.Error(t, Write(nil, receipt))
	unavailable := errors.New("report output unavailable")
	require.ErrorIs(t, Write(ordinaryDiagnosticWriter{err: unavailable}, receipt), unavailable)
	var output bytes.Buffer
	require.NoError(t, Write(&output, receipt))
	require.Contains(t, output.String(), "\"phase\":\"pre_genesis_original_store\"")
	require.Contains(t, output.String(), "\"observed_unix_ms\":1720000000000")
	require.Contains(t, output.String(), "\"count\":0")
	require.True(t, bytes.HasSuffix(output.Bytes(), []byte("\n")))
}

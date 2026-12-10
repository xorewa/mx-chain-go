package d16qualification

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type baseR32PartialObservationWriter struct {
	limit  int
	err    error
	calls  int
	output bytes.Buffer
}

func (w *baseR32PartialObservationWriter) Write(p []byte) (int, error) {
	w.calls++
	n, _ := w.output.Write(p[:w.limit])
	return n, w.err
}

// Ordinary diagnostic writes preserve the exact DTO and return the output
// sink's error without retrying or appending a second observation.
func TestQualBaseR32ObservationPartialOutput(t *testing.T) {
	observation := OriginalStore(fixtureBinding(t, "observer1"), time.UnixMilli(1720000000000), 0)
	before, err := json.Marshal(observation)
	require.NoError(t, err)
	expected := Prefix + string(before)
	encoded, err := message(observation)
	require.NoError(t, err)
	require.Equal(t, expected, encoded)
	require.EqualError(t, Write(nil, observation), "D16 qualification output unavailable")

	sinkError := errors.New("ordinary output sink interrupted")
	writer := &baseR32PartialObservationWriter{limit: len(expected) / 2, err: sinkError}
	require.ErrorIs(t, Write(writer, observation), sinkError)
	require.Equal(t, 1, writer.calls)
	require.Equal(t, expected[:writer.limit], writer.output.String())
	after, err := json.Marshal(observation)
	require.NoError(t, err)
	require.Equal(t, before, after)

	var out bytes.Buffer
	require.NoError(t, Write(&out, observation))
	require.Equal(t, expected+"\n", out.String())
}

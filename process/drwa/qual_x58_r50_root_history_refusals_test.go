package drwa

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// SYNTHETIC TEST-ONLY: these are retained-record faults at one authenticated
// native parent. A malformed history cannot yield a selected root or write
// candidate state, even when the parent itself is still readable.
func TestX58R50CommittedRootHistoryRefusesMalformedRetainedFrame(t *testing.T) {
	for _, name := range []string{"invalid wire", "wrong initial tag", "wrong frame count", "invalid selection", "wrong progress digest", "wrong active flag"} {
		t.Run(name, func(t *testing.T) {
			n := newSP222Node(t, core.MetachainShardId, true)
			source, _ := x54TestOnlyRootSelection(t)
			writer, boundary := x54RootWriter(t, n.store, source)
			require.NoError(t, writer.WriteInitial())
			_, _, err := boundary.Commit()
			require.NoError(t, err)
			built, err := writer.selected()
			require.NoError(t, err)
			frame := func(fields ...[]byte) []byte {
				raw, frameErr := writer.codec.frameBatch(true, fields...)
				require.NoError(t, frameErr)
				return raw
			}
			var raw []byte
			switch name {
			case "invalid wire":
				raw = []byte{0xff}
			case "wrong initial tag":
				raw = frame([]byte("TEST-ONLY/wrong-tag"), built.selection)
			case "wrong frame count":
				raw = frame([]byte("TEST-ONLY/wrong-count"), built.selection, []byte("extra"))
			case "invalid selection":
				raw = frame([]byte("DRWA/ROOT_SELECTED_INITIAL/v1"), []byte("TEST-ONLY/invalid-selection"))
			case "wrong progress digest", "wrong active flag":
				fields := make([][]byte, 11)
				fields[0] = bytes.Clone(built.digest)
				fields[1] = bytes.Clone(built.selected.TransitionID)
				fields[2] = []byte{byte(RootFenceDisseminating)}
				fields[3] = []byte{1}
				fields[4] = binary.BigEndian.AppendUint64(nil, built.old.ref.version.Version)
				fields[5] = bytes.Clone(built.old.ref.version.Hash)
				fields[10] = bytes.Clone(built.selection)
				if name == "wrong progress digest" {
					fields[0][0] ^= 1
				} else {
					fields[3][0] = 2
				}
				raw = frame(fields...)
			}
			qualRecordPut(t, n.store, source.selected.Keys.History, raw)
			_, err = n.store.Commit()
			require.NoError(t, err)
			history, context := x54CommittedRootAtTip(t, n, source.selected.Keys.History)
			before, journal := qualSP224State(t, n.store)
			_, err = history.ReadRootSelectedAt(context)
			require.ErrorIs(t, err, ErrRootEffectivity)
			after, afterJournal := qualSP224State(t, n.store)
			require.Equal(t, before, after)
			require.Equal(t, journal, afterJournal)
		})
	}
}

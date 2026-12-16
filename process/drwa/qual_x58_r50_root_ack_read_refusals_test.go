package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// SYNTHETIC TEST-ONLY: a retained phase credit is read from the original
// native account. Invalid phase and bitmap bytes never become an ACK.
func TestX58R50RootCreditReadRefusesInvalidPhaseAndBitmap(t *testing.T) {
	for _, name := range []string{"invalid phase", "invalid frame", "missing origin bit", "unmarked short origin", "padding bit"} {
		t.Run(name, func(t *testing.T) {
			meta := newSP222Node(t, core.MetachainShardId, true)
			selection, _ := x54TestOnlyRootSelection(t)
			x54TestOnlyAssignCreditKeys(&selection.selected)
			writer, _ := x54RootWriter(t, meta.store, selection)
			built, err := writer.selected()
			require.NoError(t, err)
			credit := &RootNativeAckCredit{writer: writer}
			phase := RootFenceDisseminating
			if name == "invalid phase" {
				phase = 0
			} else {
				var raw []byte
				if name == "invalid frame" {
					raw = []byte{0xff}
				} else {
					bitmap := byte(1)
					var firstOrigin []byte
					if name == "padding bit" {
						bitmap = 1 << 7
					} else if name == "unmarked short origin" {
						bitmap = 0
						firstOrigin = []byte{1}
					}
					raw, err = writer.codec.frameBatch(true, bytes.Clone(built.digest),
						bytes.Clone(built.selected.PhaseBindings[0]), []byte{bitmap}, firstOrigin, nil, nil)
					require.NoError(t, err)
				}
				qualRecordPut(t, meta.store, built.selected.CreditKeys[0], raw)
				_, err = meta.store.Commit()
				require.NoError(t, err)
			}
			before, journal := qualSP224State(t, meta.store)
			_, _, _, err = credit.read(built, phase)
			require.ErrorIs(t, err, ErrRootEffectivity)
			after, afterJournal := qualSP224State(t, meta.store)
			require.Equal(t, before, after)
			require.Equal(t, journal, afterJournal)
		})
	}
}

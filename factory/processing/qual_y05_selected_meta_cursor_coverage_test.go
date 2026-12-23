package processing

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

func TestY05ReplayCursorContextReadFaultKeepsCauseWithoutWrite(t *testing.T) {
	o := newQualT4Owner(t)
	unit := testscommon.CreateMemUnit()
	o.source.selectedMeta = &selectedMetaContextHistory{
		retention: &drwaFinalityEvidenceRetention{store: unit}, maxBytes: 8192,
	}
	cursor := &selectedMetaReplayCursor{Version: 1, Shard: 1,
		Genesis: o.hasher.Compute("synthetic genesis"), Domain: o.hasher.Compute("synthetic domain")}
	require.NoError(t, o.source.saveReplayCursor(cursor))
	before, err := unit.Get([]byte(selectedMetaReplayKey))
	require.NoError(t, err)
	_, readFault := os.ReadFile(filepath.Join(t.TempDir(), "missing-context-record"))
	require.ErrorIs(t, readFault, os.ErrNotExist)
	o.source.selectedMeta.retention.store = &y10SelectedContextReadFailure{Storer: unit, failure: readFault}

	got, err := o.source.loadReplayCursor()
	require.Nil(t, got)
	require.ErrorIs(t, err, os.ErrNotExist)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
	after, getErr := unit.Get([]byte(selectedMetaReplayKey))
	require.NoError(t, getErr)
	require.Equal(t, before, after)
	o.accountsUnchanged()
	require.True(t, errors.Is(err, readFault))
}

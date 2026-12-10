package processing

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/stretchr/testify/require"
)

// Option A: this is the existing SP2-22 owner, opened with explicit
// original storage identity before any account adapter is supplied to it.
// Entry 253: reuse the existing technical retention fixture, NOT any
// proposed protected-child MaxLocators/MaxCheckpoints/MaxBytes allocation.
func TestR17SP220SharedRetentionConstructor(t *testing.T) {
	dir := t.TempDir()
	hashBytes := blake2b.NewBlake2b().Size()
	parameters, limits := qualEvidenceDBConfig(), qualEvidenceLimits()
	service := dataRetriever.NewChainStorer()
	pins, err := OpenDRWAFinalityEvidenceRetention(service, dir, parameters, hashBytes, limits, true)
	require.NoError(t, err)
	require.NotNil(t, pins)
	storer, err := service.GetStorer(dataRetriever.DRWAFinalityEvidenceRetentionUnit)
	require.NoError(t, err)
	require.Same(t, pins.store, storer)
	raw, err := storer.Get([]byte(finalityRetentionKey))
	require.NoError(t, err)
	require.Equal(t, []byte("[]"), raw)

	// The existing storage owner is singular; a second late open cannot
	// reset or replace it. The production handoff must retain this pointer.
	accounts := qualSP225GenesisStore(t)
	refuse := func(open func() (*DRWAFinalityEvidenceRetention, error)) {
		t.Helper()
		root, err := accounts.RootHash()
		require.NoError(t, err)
		root = bytes.Clone(root)
		journal := accounts.JournalLen()
		rejected, err := open()
		require.ErrorIs(t, err, drwa.ErrFinalityImport)
		require.Nil(t, rejected)
		after, err := accounts.RootHash()
		require.NoError(t, err)
		require.Equal(t, root, after)
		require.Equal(t, journal, accounts.JournalLen())
		retained, err := service.GetStorer(dataRetriever.DRWAFinalityEvidenceRetentionUnit)
		require.NoError(t, err)
		require.Same(t, storer, retained)
		got, err := retained.Get([]byte(finalityRetentionKey))
		require.NoError(t, err)
		require.Equal(t, raw, got)
	}
	refuse(func() (*DRWAFinalityEvidenceRetention, error) {
		return OpenDRWAFinalityEvidenceRetention(service, dir, parameters, hashBytes, limits, false)
	})
	refuse(func() (*DRWAFinalityEvidenceRetention, error) {
		return OpenDRWAFinalityEvidenceRetention(service, dir, parameters, hashBytes, limits, true)
	})
	refuse(func() (*DRWAFinalityEvidenceRetention, error) {
		return OpenDRWAFinalityEvidenceRetention(service, filepath.Base(dir), parameters, hashBytes, limits, true)
	})
	refuse(func() (*DRWAFinalityEvidenceRetention, error) {
		return OpenDRWAFinalityEvidenceRetention(service, filepath.Join(dir, "missing-owner"), parameters, hashBytes, limits, false)
	})
	refuse(func() (*DRWAFinalityEvidenceRetention, error) {
		bad := limits
		bad.RecordBytes = 0
		return OpenDRWAFinalityEvidenceRetention(service, dir, parameters, hashBytes, bad, false)
	})

	require.NoError(t, service.CloseAll())
	reopenedService := dataRetriever.NewChainStorer()
	defer func() { require.NoError(t, reopenedService.CloseAll()) }()
	reopened, err := OpenDRWAFinalityEvidenceRetention(reopenedService, dir, parameters, hashBytes, limits, false)
	require.NoError(t, err)
	retained, err := reopenedService.GetStorer(dataRetriever.DRWAFinalityEvidenceRetentionUnit)
	require.NoError(t, err)
	require.Same(t, reopened.store, retained)
	got, err := retained.Get([]byte(finalityRetentionKey))
	require.NoError(t, err)
	require.Equal(t, raw, got)
	// An explicitly empty record-pin envelope is NOT a complete account
	// checkpoint inventory, and does not establish irreversible last use.
	require.Empty(t, reopened.entries)
}

// Each input is checked before installing any owner on the service. A valid
// input in the same creation mode is independently accepted on a new service.
func TestR17SP220SharedRetentionConstructorInputRefusals(t *testing.T) {
	for _, tc := range []struct {
		name  string
		fresh bool
	}{
		{"relative path", true},
		{"missing owner", false},
		{"unset record limit", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			hashBytes := blake2b.NewBlake2b().Size()
			parameters, limits := qualEvidenceDBConfig(), qualEvidenceLimits()
			unit := dataRetriever.DRWAFinalityEvidenceRetentionUnit
			if !tc.fresh {
				seed := dataRetriever.NewChainStorer()
				_, err := OpenDRWAFinalityEvidenceRetention(seed, dir, parameters, hashBytes, limits, true)
				require.NoError(t, err)
				require.NoError(t, seed.CloseAll())
			}

			root, badLimits := dir, limits
			switch tc.name {
			case "relative path":
				root = filepath.Base(dir)
			case "missing owner":
				root = filepath.Join(dir, "missing-owner")
			case "unset record limit":
				badLimits.RecordBytes = 0
			}

			service := dataRetriever.NewChainStorer()
			defer func() { require.NoError(t, service.CloseAll()) }()
			storer, err := service.GetStorer(unit)
			require.ErrorIs(t, err, dataRetriever.ErrStorerNotFound)
			require.Nil(t, storer)
			accounts := qualSP225GenesisStore(t)
			before, err := accounts.RootHash()
			require.NoError(t, err)
			before = bytes.Clone(before)
			journal := accounts.JournalLen()
			children, err := os.ReadDir(dir)
			require.NoError(t, err)
			rejected, err := OpenDRWAFinalityEvidenceRetention(service, root, parameters, hashBytes, badLimits, tc.fresh)
			require.ErrorIs(t, err, drwa.ErrFinalityImport)
			require.Nil(t, rejected)
			after, err := accounts.RootHash()
			require.NoError(t, err)
			require.Equal(t, before, after)
			require.Equal(t, journal, accounts.JournalLen())
			storer, err = service.GetStorer(unit)
			require.ErrorIs(t, err, dataRetriever.ErrStorerNotFound)
			require.Nil(t, storer)
			afterChildren, err := os.ReadDir(dir)
			require.NoError(t, err)
			require.Equal(t, children, afterChildren)

			control := dataRetriever.NewChainStorer()
			defer func() { require.NoError(t, control.CloseAll()) }()
			accepted, err := OpenDRWAFinalityEvidenceRetention(control, dir, parameters, hashBytes, limits, tc.fresh)
			require.NoError(t, err)
			require.NotNil(t, accepted)
			storer, err = control.GetStorer(unit)
			require.NoError(t, err)
			require.Same(t, accepted.store, storer)
			raw, err := storer.Get([]byte(finalityRetentionKey))
			require.NoError(t, err)
			require.Equal(t, []byte("[]"), raw)
			after, err = accounts.RootHash()
			require.NoError(t, err)
			require.Equal(t, before, after)
			require.Equal(t, journal, accounts.JournalLen())
		})
	}
}

package processing

import (
	"bytes"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
	"github.com/stretchr/testify/require"
)

// Exercise the local native factory's actual mode selection, not a node
// startup admission or a proof of an externally admitted transition.
func TestQualF1SP222Carry30InstalledModeSelection(t *testing.T) {
	for _, shard := range []uint32{0, 1, 2, core.MetachainShardId} {
		t.Run(map[uint32]string{0: "shard0", 1: "shard1", 2: "shard2", core.MetachainShardId: "meta"}[shard], func(t *testing.T) {
			pcf, accounts, settled := qualR31C1NativeHistoryFactory(t, shard)
			startup, candidate, identity := pcf.drwaInitialProgrammeStartup, pcf.drwaConfigurationCandidate, pcf.drwaDeploymentIdentity
			before, err := accounts.RootHash()
			require.NoError(t, err)
			root, journal := bytes.Clone(before), accounts.JournalLen()
			retentionPath := filepath.Join(startup.OriginalDatabasePath, dataRetriever.DRWAFinalityEvidenceRetentionUnit.String())
			unchanged := func(t *testing.T) {
				t.Helper()
				got, e := accounts.RootHash()
				require.NoError(t, e)
				require.Equal(t, root, got)
				require.Equal(t, journal, accounts.JournalLen())
			}
			noOwner := func(t *testing.T, want error) {
				t.Helper()
				owner, e := pcf.newDRWAFinalityImport(accounts, &processMocks.HeaderValidatorMock{}, settled...)
				if want == nil {
					require.NoError(t, e)
				} else {
					require.ErrorIs(t, e, want)
				}
				require.Nil(t, owner)
				require.Nil(t, pcf.drwaFinalityImport)
				require.Nil(t, pcf.drwaInitialProfileConstruction.source.Load())
				require.NoFileExists(t, retentionPath)
				require.NoDirExists(t, retentionPath)
				_, e = pcf.data.StorageService().GetStorer(dataRetriever.DRWAFinalityEvidenceRetentionUnit)
				require.ErrorIs(t, e, dataRetriever.ErrStorerNotFound)
				unchanged(t)
			}
			// Ordinary path, and each independently absent startup input.
			pcf.drwaConfigurationCandidate, pcf.drwaInitialProgrammeStartup = nil, nil
			noOwner(t, nil)
			pcf.drwaConfigurationCandidate = candidate
			noOwner(t, nil)
			pcf.drwaConfigurationCandidate, pcf.drwaInitialProgrammeStartup = nil, startup
			noOwner(t, nil)
			pcf.drwaConfigurationCandidate = candidate
			// An enabled candidate is not a substitute for the selected
			// original deployment identity and may not create its store.
			pcf.drwaDeploymentIdentity = nil
			noOwner(t, drwa.ErrFinalityImport)
			pcf.drwaDeploymentIdentity = identity
			// The persisted mode cannot silently create an absent unit.
			startup.Persisted = true
			noOwner(t, drwa.ErrFinalityImport)
			startup.Persisted = false

			owner, err := pcf.newDRWAFinalityImport(accounts, &processMocks.HeaderValidatorMock{}, settled...)
			require.NoError(t, err)
			require.NotNil(t, owner)
			var installed *drwa.FinalityImport
			if shard == core.MetachainShardId {
				installed = owner.(*drwaMetaFinalityImport).FinalityImport
			} else {
				installed = owner.(*drwa.FinalityImport)
			}
			require.Same(t, installed, pcf.drwaFinalityImport)
			source := installed.EvidenceRetention().(*drwaFinalityEvidence)
			require.NotNil(t, source.history)
			require.NotNil(t, source.retention)
			require.Same(t, source, pcf.drwaInitialProfileConstruction.source.Load())
			store, err := pcf.data.StorageService().GetStorer(dataRetriever.DRWAFinalityEvidenceRetentionUnit)
			require.NoError(t, err)
			require.Same(t, store, source.retention.store)
			require.DirExists(t, retentionPath)
			unchanged(t)
		})
	}
}

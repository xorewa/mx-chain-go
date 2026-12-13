package processing

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
	"github.com/stretchr/testify/require"
)

// Complement F1's exact mode selection with ordinary metadata readback in
// each local role. These native storage records are not admission evidence.
func TestQualBaseSP222Carry30OrdinaryReadbackAllRoles(t *testing.T) {
	plainDir := t.TempDir()
	plain := dataRetriever.NewChainStorer()
	t.Cleanup(func() { require.NoError(t, plain.CloseAll()) })
	want := r22OrdinaryStorageTranscript(t, plainDir, plain, nil, nil)
	for _, shard := range []uint32{0, 1, 2, core.MetachainShardId} {
		t.Run(fmt.Sprint(shard), func(t *testing.T) {
			writerDir := t.TempDir()
			pcf, accounts, settled := qualR31C1NativeHistoryFactory(t, shard)
			root, err := accounts.RootHash()
			require.NoError(t, err)
			before, journal := bytes.Clone(root), accounts.JournalLen()
			handler, err := pcf.newDRWAFinalityImport(accounts, &processMocks.HeaderValidatorMock{}, settled...)
			require.NoError(t, err)
			var installed *drwa.FinalityImport
			if shard == core.MetachainShardId {
				installed = handler.(*drwaMetaFinalityImport).FinalityImport
			} else {
				installed = handler.(*drwa.FinalityImport)
			}
			require.Same(t, installed, pcf.drwaFinalityImport)
			require.Equal(t, shard, installed.SelfShardID())
			source := installed.EvidenceRetention().(*drwaFinalityEvidence)
			service := pcf.data.StorageService().(*dataRetriever.ChainStorer)
			got := r22OrdinaryStorageTranscript(t, writerDir, service, nil, func() {
				for _, record := range r22OrdinaryStorageRecords(t) {
					switch record.unit {
					case dataRetriever.BlockHeaderUnit, dataRetriever.MetaBlockUnit:
						header, err := source.Header(record.header.GetShardID(), record.hash)
						require.NoError(t, err)
						raw, err := pcf.coreData.InternalMarshalizer().Marshal(header)
						require.NoError(t, err)
						require.Equal(t, record.raw, raw)
					case dataRetriever.ExecutionResultsUnit:
						raw, err := source.ExecutionResult(record.hash, record.header.GetEpoch())
						require.NoError(t, err)
						require.Equal(t, record.raw, raw)
					}
				}
			})
			require.Equal(t, want, got)
			after, err := accounts.RootHash()
			require.NoError(t, err)
			require.Equal(t, before, after)
			require.Equal(t, journal, accounts.JournalLen())
		})
	}
}

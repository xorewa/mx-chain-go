package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// The existing GAS/source fixtures use native protected records/trie with a
// test-scoped class, value and canonical evidence supplier. This observation
// is not a native regulated debit or value settlement.
func TestQualSP245ReadRetainedAdministrativeSource(t *testing.T) {
	for _, scenario := range []string{"OPEN", "CONSUMED", "EXPIRED"} {
		t.Run(scenario, func(t *testing.T) {
			meta, host, id := sp253Executable(t, 1)
			require.NoError(t, meta.g.start(meta.x, id, []byte("synthetic-current-start")))
			source := sp253Source(t, 1, host.projection)
			switch scenario {
			case "CONSUMED":
				require.NoError(t, source.consume())
			case "EXPIRED":
				source.context = qualGovernedContext(t, source.clock, 1, uint64(host.projection.expiry))
				require.NoError(t, source.close("EXPIRED"))
			}
			reader, proof := sp253Witness(t, meta, source, 1)
			// The verified retained record remains observable after E.
			meta.x = qualGovernedContext(t, meta.c, core.MetachainShardId, 200)
			before := meta.s.JournalLen()
			root, err := meta.s.RootHash()
			require.NoError(t, err)
			read, err := meta.g.observeAdministrativeTransferSource(meta.x, reader, id, proof)
			require.NoError(t, err)
			want := scenario
			if scenario == "EXPIRED" {
				want = "CLOSED_UNUSED"
			}
			require.Equal(t, want, read.status)
			require.Equal(t, before, meta.s.JournalLen())
			after, err := meta.s.RootHash()
			require.NoError(t, err)
			require.Equal(t, root, after)
			r, _, _, err := meta.g.load(id)
			require.NoError(t, err)
			require.Equal(t, "IN_PROGRESS", r.status, "observation does not terminalize GAS")
			meta.count(t, 1)
			// The source fact is readable only in the consuming metachain context.
			meta.x = qualGovernedContext(t, meta.c, 1, 200)
			meta.denied(t, func() error {
				obs, err := meta.g.observeAdministrativeTransferSource(meta.x, reader, id, proof)
				require.Nil(t, obs)
				return err
			})
			meta.x = qualGovernedContext(t, meta.c, core.MetachainShardId, 200)
			if scenario == "EXPIRED" {
				require.NoError(t, meta.g.reconcileAdministrativeTransferUnused(meta.x, reader, id, proof))
				read, err = meta.g.observeAdministrativeTransferSource(meta.x, reader, id, proof)
				require.NoError(t, err)
				require.Equal(t, "CLOSED_UNUSED", read.status)
				require.Equal(t, "EXPIRED", read.reason)
			}
		})
	}
}

func TestQualSP245ReadAdministrativeSourceUnavailable(t *testing.T) {
	meta, _, id := sp253Executable(t, 1)
	require.NoError(t, meta.g.start(meta.x, id, []byte("synthetic-current-start")))
	obs, err := meta.g.observeAdministrativeTransferSource(meta.x, nil, id, nil)
	require.Error(t, err)
	require.Nil(t, obs)
	var absent *governedActionRecords
	obs, err = absent.observeAdministrativeTransferSource(meta.x, nil, id, nil)
	require.Error(t, err)
	require.Nil(t, obs)
}

func TestQualSP245ReadAdministrativeSourceMissingInputs(t *testing.T) {
	meta, host, id := sp253Executable(t, 1)
	// No armed action yet: the observation remains unavailable.
	other, otherHost, otherID := sp253Executable(t, 1)
	require.NoError(t, other.g.start(other.x, otherID, []byte("synthetic-current-start")))
	source := sp253Source(t, 1, otherHost.projection)
	reader, proof := sp253Witness(t, meta, source, 1)
	observe := func(id, proof []byte) {
		t.Helper()
		meta.denied(t, func() error {
			obs, err := meta.g.observeAdministrativeTransferSource(meta.x, reader, id, proof)
			require.Nil(t, obs)
			return err
		})
	}
	observe(id, proof)
	observe([]byte("unavailable-action"), proof)
	require.NoError(t, meta.g.start(meta.x, id, []byte("synthetic-current-start")))
	observe(id, nil)
	host.resolveErr = errAdministrativeTransfer
	observe(id, proof)
	host.resolveErr = nil
	meta.g.host = meta.h
	observe(id, proof)
	meta.g.host = host
}

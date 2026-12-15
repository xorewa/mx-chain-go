package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// TEST ONLY: call the installed finality host's observation boundary with an
// exact candidate, but without finality authority. Each attempted bypass must
// stop before an authoritative head or retained history is changed.
func TestX46EmergencyFinalityObservationRequiresPrepaidHistory(t *testing.T) {
	all := qualSP227Rosters(t)
	meta := f1EmergencyNew(t, core.MetachainShardId, nil, all)
	replication := &emergencyReplication{owner: meta.o, funding: meta.funding}
	require.NoError(t, replication.bindHistory())
	s := EmergencyHeadSubject{Token: []byte("RWA-abcdef"), Subject: []byte("RWA-abcdef"), Scope: EmergencyTokenScope}
	metaBlock := meta.n.next(false)
	require.NoError(t, meta.n.begin(metaBlock))
	candidate, predecessor, err := meta.o.proposal(meta.proposal(s, EmergencyInitialize, 0))
	require.NoError(t, err)
	_, finalRaw, err := replication.precommitHistoryWrite(s, &candidate, predecessor)
	require.NoError(t, err)
	mark, root := meta.n.store.JournalLen(), meta.n.root()
	_, err = (*finalityHost)(meta.n.imp).Observe(finalRaw)
	require.ErrorIs(t, err, ErrFinalityImport, "a direct observation cannot claim import finality")
	require.Equal(t, mark, meta.n.store.JournalLen())
	require.Equal(t, root, meta.n.root())
	meta.n.imp.importing, meta.n.imp.importingEpoch = true, metaBlock.GetEpoch()
	replication.prepaidRequired = true
	_, err = (*finalityHost)(meta.n.imp).Observe(finalRaw)
	require.ErrorIs(t, err, ErrEmergencyHead, "the paid source must have its precommitted history slot")
	require.Equal(t, mark, meta.n.store.JournalLen())
	require.Equal(t, root, meta.n.root())
	meta.n.imp.importing = false

	local := f1EmergencyNew(t, 0, nil, all)
	require.NoError(t, local.o.BindReplicaHistory(sp223Ample()))
	localBlock := local.n.next(false)
	require.NoError(t, local.n.begin(localBlock))
	local.n.imp.importing, local.n.imp.importingEpoch = true, localBlock.GetEpoch()
	mark, root = local.n.store.JournalLen(), local.n.root()
	_, err = (*finalityHost)(local.n.imp).Observe(finalRaw)
	require.ErrorIs(t, err, ErrEmergencyHead, "a shard cannot observe a final head without its replica precommit")
	require.Equal(t, mark, local.n.store.JournalLen())
	require.Equal(t, root, local.n.root())
}

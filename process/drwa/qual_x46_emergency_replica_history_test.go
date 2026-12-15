package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// TEST ONLY: native finality owners and an actual in-process canonical proof
// reader; the fixture's resource ceiling is not an admitted C9 selection.
func TestX46EmergencyReplicaHistoryPromotesExactVersions(t *testing.T) {
	all := qualSP227Rosters(t)
	evidence := &f1EmergencyEvidence{shards: map[uint32]*EmergencyHeadOwner{}}
	meta := f1EmergencyNew(t, core.MetachainShardId, evidence, all)
	evidence.meta = meta.o
	local := f1EmergencyNew(t, 0, evidence, all)
	evidence.shards[0] = local.o
	require.ErrorIs(t, local.o.BindReplicaHistory(RegistrationResourceLimits{}), ErrEmergencyHead,
		"an unbounded shard history is never installed")
	var nilOwner *EmergencyHeadOwner
	require.ErrorIs(t, nilOwner.BindReplicaHistory(sp223Ample()), ErrEmergencyHead)
	_, err := nilOwner.ReadReplicaHistory(EmergencyHeadSubject{}, 1)
	require.ErrorIs(t, err, ErrEmergencyHead)
	require.ErrorIs(t, meta.o.BindReplicaHistory(sp223Ample()), ErrEmergencyHead,
		"the metachain owns full source history, not a shard replica history")
	require.NoError(t, local.o.BindReplicaHistory(sp223Ample()))
	require.ErrorIs(t, local.o.BindReplicaHistory(sp223Ample()), ErrEmergencyHead, "one shard resource owner")
	var nilHistory *emergencyReplicaHistory
	_, err = nilHistory.key(EmergencyHeadSubject{}, 1)
	require.ErrorIs(t, err, ErrEmergencyHead)
	require.ErrorIs(t, nilHistory.precommit(emergencyCandidate{}, nil), ErrEmergencyHead)
	require.ErrorIs(t, nilHistory.promote(nil, 0), ErrEmergencyHead)
	s := EmergencyHeadSubject{Token: []byte("RWA-abcdef"), Scope: EmergencyTokenScope, Subject: []byte("RWA-abcdef")}
	_, err = local.o.replicaHistory.key(s, 0)
	require.ErrorIs(t, err, ErrEmergencyHead)
	_, err = local.o.replicaHistory.key(EmergencyHeadSubject{}, 1)
	require.ErrorIs(t, err, ErrEmergencyHead)
	// TEST ONLY: keep a valid token subject, but narrow the installed record
	// bound until the second history-key frame no longer fits.
	subjectKey, err := local.o.key(s)
	require.NoError(t, err)
	selectedRecordBytes := local.o.codec.maxBytes
	local.o.codec.maxBytes = len(subjectKey) + 11
	_, err = local.o.replicaHistory.key(s, 1)
	require.Error(t, err, "a valid subject still needs room for its version-qualified history key")
	local.o.codec.maxBytes = selectedRecordBytes
	_, err = local.o.ReadReplicaHistory(s, 0)
	require.ErrorIs(t, err, ErrEmergencyHead)
	_, err = local.o.ReadReplicaHistory(EmergencyHeadSubject{}, 1)
	require.ErrorIs(t, err, ErrEmergencyHead, "invalid subjects cannot address retained replica history")
	first := meta.n.next(false)
	require.NoError(t, meta.n.begin(first))
	require.NoError(t, meta.stage(meta.proposal(s, EmergencyInitialize, 0)))
	meta.finalize(first)
	key, err := meta.o.key(s)
	require.NoError(t, err)
	physical, err := meta.o.heads.key("final", key)
	require.NoError(t, err)
	replicate := func(version uint64) {
		c, _, e := meta.o.currentCandidate(s)
		require.NoError(t, e)
		require.Equal(t, version, c.head.Version)
		fixture, proof := f1EmergencyCanonicalProof(t, meta, 0, physical)
		tip := fixture.hash(fixture.w.MetaHeaders[len(fixture.w.MetaHeaders)-1])
		block := local.n.next(false, tip)
		require.NoError(t, local.n.begin(block))
		raw, e := local.n.mar.Marshal(block)
		require.NoError(t, e)
		source := &sp223Block{hash: local.n.hash(block), header: raw, epoch: block.GetEpoch()}
		host, e := NewConvergenceHost(ArgsConvergenceHost{Accounts: local.n.faults, Records: local.o.codec,
			Reader: fixture.reader, Block: source, Limits: sp223Ample(), EvidenceBytes: 1 << 20})
		require.NoError(t, e)
		local.o.args.ReplicaAuthority = &emergencyCanonicalSource{owner: local.o, host: host}
		selectedLimits := local.o.replicaHistory.budget.limits
		local.o.replicaHistory.budget.limits.retainedBytes = 1
		beforeBounded := local.n.root()
		journalBounded := local.n.store.JournalLen()
		require.Error(t, local.o.StageReplica(c.head, c.operation, c.previousVersion, c.previousID, proof,
			func(uint64) error { return nil }), "the native replica stage must refuse an unreservable history record")
		require.Equal(t, beforeBounded, local.n.root())
		require.Equal(t, journalBounded, local.n.store.JournalLen())
		local.o.replicaHistory.budget.limits = selectedLimits
		badCandidate := *c
		badCandidate.head.Version = 0
		require.ErrorIs(t, local.o.replicaHistory.precommit(badCandidate, c.previousID), ErrEmergencyHead,
			"zero version cannot reserve a shard history key")
		finalRaw, _, e := meta.o.heads.final(key)
		require.NoError(t, e)
		require.Error(t, local.o.replicaHistory.promote([]byte("forged final item"), block.GetEpoch()),
			"a malformed native final item cannot promote shard history")
		require.ErrorIs(t, local.o.replicaHistory.promote(finalRaw, block.GetEpoch()), ErrEmergencyHead,
			"a final item without a matching precommit cannot create applied history")
		if version == 2 {
			wrong := bytes.Clone(c.previousID)
			wrong[0] ^= 1
			before := local.n.root()
			journal := local.n.store.JournalLen()
			require.ErrorIs(t, local.o.StageReplica(c.head, c.operation, c.previousVersion, wrong, proof,
				func(uint64) error { return nil }), ErrEmergencyHead)
			require.Equal(t, before, local.n.root())
			require.Equal(t, journal, local.n.store.JournalLen())
		}
		require.NoError(t, local.o.StageReplica(c.head, c.operation, c.previousVersion, c.previousID, proof, func(uint64) error { return nil }))
		require.ErrorIs(t, local.o.replicaHistory.precommit(*c, c.previousID), ErrEmergencyHead,
			"a second native stage cannot overwrite retained pending history")
		_, e = local.o.ReadReplicaHistory(s, version)
		require.ErrorIs(t, e, ErrEmergencyHead)
		local.finalize(block)
		got, e := local.o.ReadReplicaHistory(s, version)
		require.NoError(t, e)
		require.Equal(t, c.head, *got)
		retainedKey, e := local.o.replicaHistory.key(s, version)
		require.NoError(t, e)
		account, e := local.o.codec.state.systemAccount()
		require.NoError(t, e)
		retainedRaw, _, e := account.RetrieveValue(retainedKey)
		require.NoError(t, e)
		fields, e := local.o.codec.unframe(retainedRaw, 2)
		require.NoError(t, e)
		require.NoError(t, local.o.replicaHistory.promote(fields[0], block.GetEpoch()),
			"replaying the same final item is idempotent")
		checkpoint := local.n.store.JournalLen()
		bad, e := local.o.codec.frame(fields[0], []byte{2})
		require.NoError(t, e)
		require.NoError(t, account.SaveKeyValue(retainedKey, bad))
		require.NoError(t, local.o.args.Accounts.SaveAccount(account))
		_, e = local.o.ReadReplicaHistory(s, version)
		require.ErrorIs(t, e, ErrEmergencyHead, "non-final marker cannot be read as applied")
		require.ErrorIs(t, local.o.replicaHistory.promote(fields[0], block.GetEpoch()), ErrEmergencyHead)
		require.NoError(t, local.n.store.RevertToSnapshot(checkpoint))
		checkpoint = local.n.store.JournalLen()
		bad, e = local.o.codec.frame([]byte("forged final head"), []byte{1})
		require.NoError(t, e)
		require.NoError(t, account.SaveKeyValue(retainedKey, bad))
		require.NoError(t, local.o.args.Accounts.SaveAccount(account))
		_, e = local.o.ReadReplicaHistory(s, version)
		require.ErrorIs(t, e, ErrEmergencyHead, "a final marker cannot authenticate forged head bytes")
		require.NoError(t, local.n.store.RevertToSnapshot(checkpoint))
	}
	replicate(1)
	second := meta.n.next(false)
	require.NoError(t, meta.n.begin(second))
	require.NoError(t, meta.stage(meta.proposal(s, EmergencyAdd, 1)))
	meta.finalize(second)
	replicate(2)
	retained, err := local.o.ReadReplicaHistory(s, 1)
	require.NoError(t, err)
	require.False(t, retained.Active)
	current, err := local.o.CurrentHead(s)
	require.NoError(t, err)
	require.Equal(t, uint64(2), current.Version)
	require.True(t, current.Active)
}

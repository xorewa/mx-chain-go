package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// TEST ONLY: exercise the existing shard history owner with a valid source
// candidate. The direct calls here check retained-record fault handling; they
// do not assert that direct promotion is a canonical finality event.
func TestX46EmergencyReplicaHistoryAccountFaults(t *testing.T) {
	all := qualSP227Rosters(t)
	meta := f1EmergencyNew(t, core.MetachainShardId, nil, all)
	s := EmergencyHeadSubject{Token: []byte("RWA-abcdef"), Scope: EmergencyTokenScope, Subject: []byte("RWA-abcdef")}
	metaBlock := meta.n.next(false)
	require.NoError(t, meta.n.begin(metaBlock))
	candidate, predecessor, err := meta.o.proposal(meta.proposal(s, EmergencyInitialize, 0))
	require.NoError(t, err)

	for _, kind := range []string{"load", "read", "write"} {
		t.Run(kind, func(t *testing.T) {
			seed := f1EmergencyNew(t, 0, nil, all)
			faults := &sp223Faults{qualNativeStore: seed.n.store, at: 1 << 30, kind: kind}
			local := f1EmergencyNewOnStore(t, 0, nil, all, seed.n.store, faults)
			require.NoError(t, local.o.BindReplicaHistory(sp223Ample()))
			history := local.o.replicaHistory
			require.Error(t, history.precommit(candidate, predecessor),
				"a replica record needs the executing native block epoch")
			block := local.n.next(false)
			require.NoError(t, local.n.begin(block))
			invalid := candidate
			invalid.head.Profile = nil
			require.Error(t, history.precommit(invalid, predecessor),
				"an invalid final head cannot reserve replica history")
			selectedLimits := history.budget.limits
			history.budget.limits.retainedBytes = 1
			require.Error(t, history.precommit(candidate, predecessor),
				"a bounded replica cannot reserve beyond its retained budget")
			history.budget.limits = selectedLimits
			mark := local.n.store.JournalLen()
			root := local.n.root()
			faults.calls, faults.at = 0, 1<<30
			require.NoError(t, history.precommit(candidate, predecessor))
			precommitCalls := faults.calls
			require.Greater(t, precommitCalls, 0)
			require.NoError(t, local.n.store.RevertToSnapshot(mark))
			require.Equal(t, root, local.n.root())
			refusals := 0
			for at := 0; at < precommitCalls; at++ {
				faults.calls, faults.at = 0, at
				if e := history.precommit(candidate, predecessor); e != nil {
					refusals++
				}
				require.NoError(t, local.n.store.RevertToSnapshot(mark))
			}
			require.Greater(t, refusals, 0, "native %s fault must refuse at least one precommit step", kind)

			faults.calls, faults.at = 0, 1<<30
			require.NoError(t, history.precommit(candidate, predecessor))
			key, err := history.key(s, candidate.head.Version)
			require.NoError(t, err)
			account, err := local.o.codec.state.systemAccount()
			require.NoError(t, err)
			raw, _, err := account.RetrieveValue(key)
			require.NoError(t, err)
			fields, err := local.o.codec.unframe(raw, 2)
			require.NoError(t, err)
			finalRaw := fields[0]
			mark = local.n.store.JournalLen()
			root = local.n.root()
			finalFields, err := local.o.codec.unframe(finalRaw, 5)
			require.NoError(t, err)
			finalFields[0] = []byte("invalid native head")
			malformedFinal, err := local.o.codec.frame(finalFields...)
			require.NoError(t, err)
			require.Error(t, history.promote(malformedFinal, block.GetEpoch()),
				"a framed but invalid final item cannot promote the retained replica")
			corrupt, err := local.o.codec.frame([]byte("wrong final item"), []byte{0})
			require.NoError(t, err)
			require.NoError(t, account.SaveKeyValue(key, corrupt))
			require.NoError(t, local.o.args.Accounts.SaveAccount(account))
			require.ErrorIs(t, history.promote(finalRaw, block.GetEpoch()), ErrEmergencyHead,
				"the retained pending item must equal the final item byte for byte")
			require.NoError(t, local.n.store.RevertToSnapshot(mark))
			faults.calls, faults.at = 0, 1<<30
			require.NoError(t, history.promote(finalRaw, block.GetEpoch()))
			promoteCalls := faults.calls
			require.Greater(t, promoteCalls, 0)
			require.NoError(t, local.n.store.RevertToSnapshot(mark))
			require.Equal(t, root, local.n.root())
			refusals = 0
			for at := 0; at < promoteCalls; at++ {
				faults.calls, faults.at = 0, at
				if e := history.promote(finalRaw, block.GetEpoch()); e != nil {
					refusals++
				}
				require.NoError(t, local.n.store.RevertToSnapshot(mark))
			}
			require.Greater(t, refusals, 0, "native %s fault must refuse at least one promotion step", kind)
			if kind != "write" {
				faults.calls, faults.at = 0, 1<<30
				require.NoError(t, history.promote(finalRaw, block.GetEpoch()))
				got, e := local.o.ReadReplicaHistory(s, candidate.head.Version)
				require.NoError(t, e)
				expectedHead, e := local.o.encodeHead(candidate.head)
				require.NoError(t, e)
				actualHead, e := local.o.encodeHead(*got)
				require.NoError(t, e)
				require.Equal(t, expectedHead, actualHead,
					"the retained replica must decode to the exact canonical head bytes")
				readCalls := faults.calls
				readRefusals := 0
				for at := 0; at < readCalls; at++ {
					faults.calls, faults.at = 0, at
					_, e = local.o.ReadReplicaHistory(s, candidate.head.Version)
					if e != nil {
						readRefusals++
					}
				}
				require.Greater(t, readRefusals, 0, "native %s fault must refuse a retained history read", kind)
			}
		})
	}
}

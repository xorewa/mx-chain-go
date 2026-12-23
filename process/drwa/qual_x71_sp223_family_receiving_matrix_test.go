package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Use the production reader with a separate, evidence-scoped node cache for
// each metachain. The caller supplies the selected family owner.
func x71NativeReceivingWorld(t *testing.T, w *sp223World, owners map[string]ConvergenceFamilyOwner) {
	t.Helper()
	exclusions, err := common.NewRoundExclusionHandler(nil)
	require.NoError(t, err)
	host, err := NewNativeConvergenceHost(ArgsNativeConvergenceHost{
		Accounts: w.store, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: w.hasher,
		EnableEpochsHandler: w.reader.accounts.args.EnableEpochsHandler, MaxTrieLevelInMemory: 5,
		Validator: w.reader.validator, Proofs: w.reader.proofs, Integrity: w.reader.integrity,
		Exclusions: exclusions, Block: w.block, Limits: w.limits, RecordBytes: 4096,
		EvidenceBytes: 1 << 20, Owners: owners,
	})
	require.NoError(t, err)
	boundary, err := NewRollbackContainment(w.store)
	require.NoError(t, err)
	records, err := newConvergenceRecords(w.store, boundary, &marshal.GogoProtoMarshalizer{}, w.hasher, 4096, 16, host)
	require.NoError(t, err)
	w.host, w.records = host, records
}

func x71SyntheticReceivingOwners(w *sp223World) map[string]ConvergenceFamilyOwner {
	owners := make(map[string]ConvergenceFamilyOwner, len(convergenceFamilies))
	for family := range convergenceFamilies {
		owners[family] = w.owner
	}
	return owners
}

// A representative phase of every defined family crosses the same canonical
// reader and retained-record boundary on two independent metachain stores.
// The full 29-phase binding matrix remains TestQualSP223EveryFamilyAndPhaseThroughTheProductionHost;
// the all-coordinate mismatch matrix remains TestQualSP223AcknowledgementOfAnotherContextDoesNotCount.
func TestQualX71SP223EveryFamilyReceivingIsIndependentOfNodeCacheAndRecovers(t *testing.T) {
	pairs := [][2]string{
		{ConvergenceFamilyBootstrap, "TYPE_PROFILE_READINESS"},
		{ConvergenceFamilySetup, "SETUP_READY_ACK"},
		{ConvergenceFamilyCEB, "CURRENT_ACK"},
		{ConvergenceFamilyContinuation, "cancellation-fence"},
		{ConvergenceFamilyRecoveryCEB, "PREPARED_ACK"},
		{ConvergenceFamilyRebindFence, "FENCE_ACTIVATION_ACK"},
		{ConvergenceFamilyRoot, "ROOT_FENCE_ACK"},
		{ConvergenceFamilyRetirement, "WIND_DOWN_SEALED"},
	}
	require.Len(t, pairs, len(convergenceFamilies))
	for i, pair := range pairs {
		t.Run(pair[0], func(t *testing.T) {
			a, b := sp223New(t, sp223Ample()), sp223New(t, sp223Ample())
			x71NativeReceivingWorld(t, a, x71SyntheticReceivingOwners(a))
			x71NativeReceivingWorld(t, b, x71SyntheticReceivingOwners(b))
			before := a.root()
			require.Equal(t, before, b.root())
			makeTransition := func(w *sp223World) convergenceTransition {
				tr := w.transition(pair[0], pair[1], byte(180+i), false)
				tr.shards = []uint32{0, 1}
				tr.requiredSet = w.hasher.Compute(string(qualRecordFrame([]byte{0, 0, 0, 0}, []byte{0, 0, 0, 1})))
				w.admit(tr)
				return tr
			}
			first, second := makeTransition(a), makeTransition(b)
			binding := a.binding(first)
			require.Equal(t, binding, b.binding(second))
			require.NoError(t, a.records.create(first))
			require.NoError(t, b.records.create(second))
			require.Equal(t, a.root(), b.root(), "the retained phase is a consensus record, not node history")
			acks := []*sp223Ack{sp223Acknowledge(t, 0, 11, binding), sp223Acknowledge(t, 1, 11, binding)}

			// A cache with unrelated local bytes and an empty cache must reach
			// the same decision from the same native S/H/M/B proof at B.
			a.host.cache.nodes["node-local-only"] = []byte("not an authenticated proof node")
			require.Empty(t, b.host.cache.nodes)
			for node, w := range []*sp223World{a, b} {
				w.enter(acks[0])
				tr := []convergenceTransition{first, second}[node]
				require.NoError(t, w.records.acknowledge(tr, 0, acks[0].origin, acks[0].evidence(t, binding)))
			}
			require.Equal(t, a.root(), b.root())
			require.NotContains(t, a.host.cache.nodes, "node-local-only")

			// Previously read proof nodes cannot supply a missing account proof
			// for the next shard, even on the node that has read an ACK already.
			a.enter(acks[1])
			missing := acks[1].witness(t, binding)
			missing.Account.AccountProof = nil
			root := a.root()
			require.Error(t, a.records.acknowledge(first, 1, acks[1].origin, sp223Evidence(t, missing)))
			require.Equal(t, root, a.root())

			// Concurrent entry of another native operation cannot credit the
			// same shard while this store's rollback boundary is occupied.
			entered, release, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
			go func() {
				done <- a.records.boundary.Execute(func() (*vmcommon.VMOutput, error) {
					close(entered)
					<-release
					return nil, nil
				})
			}()
			<-entered
			err := a.records.acknowledge(first, 1, acks[1].origin, acks[1].evidence(t, binding))
			close(release)
			require.ErrorIs(t, err, ErrExecutionBusy)
			require.NoError(t, <-done)
			require.Equal(t, root, a.root())
			for node, w := range []*sp223World{a, b} {
				w.enter(acks[1])
				tr := []convergenceTransition{first, second}[node]
				require.NoError(t, w.records.acknowledge(tr, 1, acks[1].origin, acks[1].evidence(t, binding)))
				require.NoError(t, w.records.complete(tr))
			}
			terminal := a.root()
			require.Equal(t, terminal, b.root())
			_, progress, err := a.records.observe(first)
			require.NoError(t, err)
			require.Equal(t, "COMPLETE", progress.status)
			require.NoError(t, a.host.VerifyParent(binding, progress.commitment))

			for node, w := range []*sp223World{a, b} {
				w.restart()
				x71NativeReceivingWorld(t, w, x71SyntheticReceivingOwners(w))
				w.enter(acks[0])
				tr := []convergenceTransition{first, second}[node]
				require.NoError(t, w.records.acknowledge(tr, 0, acks[0].origin, acks[0].evidence(t, binding)))
				require.Equal(t, terminal, w.root(), "replay after cold reconstruction cannot add credit")
			}

			// Reorganisation to the retained predecessor removes the phase and
			// parent. Replaying the authenticated native work recreates exactly
			// the same terminal root as the independently retained node.
			require.NoError(t, a.store.RecreateTrie(holders.NewDefaultRootHashesHolder(before)))
			x71NativeReceivingWorld(t, a, x71SyntheticReceivingOwners(a))
			a.enter(acks[0])
			require.Error(t, a.records.acknowledge(first, 0, acks[0].origin, acks[0].evidence(t, binding)))
			require.Equal(t, before, a.root())
			require.NoError(t, a.records.create(first))
			for _, ack := range acks {
				a.enter(ack)
				require.NoError(t, a.records.acknowledge(first, ack.shard, ack.origin, ack.evidence(t, binding)))
			}
			require.NoError(t, a.records.complete(first))
			require.True(t, bytes.Equal(terminal, a.root()))
		})
	}
}

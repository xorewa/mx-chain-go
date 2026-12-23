package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/stretchr/testify/require"
)

type x71TwoNodeConsumer struct {
	w       *sp223World
	drivers *PhaseDrivers
	host    *ConvergenceHost
	preB    []byte
}

// The selected S/H/M/B proof is the same on both nodes. The native records,
// canonical reader, phase source and first consumer are independently built
// over each node's own account trie; only one node has unrelated local cache.
func x71TwoNodeFirstConsumer(t *testing.T, w *sp223World, owner *NativeConvergenceRecordOwner,
	ack *sp223Ack, family, phase string, settle bool) *x71TwoNodeConsumer {
	t.Helper()
	host, finality := qualF3R1NativeHost(t, w.store, ack.f.reader, w.limits, 3)
	require.NoError(t, host.SetFamilyOwner(family, owner))
	presenter, err := NewPhaseAcknowledgements(ArgsPhaseAcknowledgements{Accounts: w.store,
		Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: w.hasher, RecordBytes: 4096, Shards: 3, Host: host})
	require.NoError(t, err)
	source, err := host.NativePhaseSource(family, phase)
	require.NoError(t, err)
	require.NoError(t, presenter.SetPhase(family, phase, source, nil))
	drivers, err := NewPhaseDrivers(&BootstrapStateOrigin{}, presenter)
	require.NoError(t, err)
	require.NoError(t, drivers.SetHeaderTimeSource(sp238HIssued{}))
	require.NoError(t, drivers.SetAcknowledgePrice(sp238AcknowledgePrice))
	if settle {
		for _, m := range ack.f.metas[1:] {
			encoded := ack.f.encode(t, m)
			require.NoError(t, finality.BeginBlock(m, ack.f.hash(encoded)))
			finality.EndBlock(true)
			_, err = w.store.Commit()
			require.NoError(t, err)
		}
	}
	preB := w.root()
	b := &block.MetaBlockV3{}
	require.NoError(t, ack.f.r.codec.marshaller.Unmarshal(b, ack.f.w.Consumer))
	require.NoError(t, finality.BeginBlock(b, ack.f.bHash))
	return &x71TwoNodeConsumer{w: w, drivers: drivers, host: host, preB: preB}
}

func TestQualX71SP223TwoNodeFirstConsumerIgnoresLocalReceiptHistory(t *testing.T) {
	for _, family := range []string{ConvergenceFamilyCEB, ConvergenceFamilyContinuation,
		ConvergenceFamilyRecoveryCEB, ConvergenceFamilyRebindFence} {
		t.Run(family, func(t *testing.T) {
			fa, first := x71JoinedFamilyHead(t, family)
			fb, second := x71JoinedFamilyHead(t, family)
			a, oa := x71JoinedReceivingWorld(t, fa, family)
			b, ob := x71JoinedReceivingWorld(t, fb, family)
			require.Equal(t, a.root(), b.root())
			binding := a.binding(first)
			require.Equal(t, binding, b.binding(second))
			require.NoError(t, a.records.create(first))
			require.NoError(t, b.records.create(second))
			_, err := a.store.Commit()
			require.NoError(t, err)
			_, err = b.store.Commit()
			require.NoError(t, err)
			ack := sp223Acknowledge(t, 0, 11, binding)
			phase := string(first.context.phase)
			na := x71TwoNodeFirstConsumer(t, a, oa, ack, family, phase, true)
			nb := x71TwoNodeFirstConsumer(t, b, ob, ack, family, phase, true)
			_, err = a.store.Commit()
			require.NoError(t, err)
			_, err = b.store.Commit()
			require.NoError(t, err)
			preCredit := a.root()
			require.Equal(t, preCredit, b.root())
			input := sp238Call(PhaseAcknowledgeFunctionName, []byte(family), []byte(phase), first.token,
				sp238Index(0), ack.origin, ack.evidence(t, binding))
			broken := sp238Call(PhaseAcknowledgeFunctionName, []byte(family), []byte(phase), first.token,
				sp238Index(0), ack.origin, ack.evidence(t, binding))
			broken.Arguments[len(broken.Arguments)-1][len(broken.Arguments[len(broken.Arguments)-1])-1] ^= 1
			for _, node := range []*x71TwoNodeConsumer{na, nb} {
				uncredited := node.w.root()
				journal := node.w.store.JournalLen()
				_, _, driveErr := node.drivers.Drive(broken, sp238AcknowledgePrice)
				require.Error(t, driveErr, "mutated canonical witness must refuse on each node")
				require.Equal(t, uncredited, node.w.root())
				require.Equal(t, journal, node.w.store.JournalLen())
			}
			na.host.cache.nodes["node-only-receipt"] = []byte("unproved")
			require.Contains(t, na.host.cache.nodes, "node-only-receipt")
			for _, node := range []*x71TwoNodeConsumer{na, nb} {
				_, left, driveErr := node.drivers.Drive(input, sp238AcknowledgePrice)
				require.NoError(t, driveErr)
				require.Zero(t, left)
			}
			require.Equal(t, a.root(), b.root(), "node-local receipt cannot select a different consensus result")
			require.NotContains(t, na.host.cache.nodes, "node-only-receipt")
			credited := a.root()
			for _, node := range []*x71TwoNodeConsumer{na, nb} {
				_, _, driveErr := node.drivers.Drive(input, sp238AcknowledgePrice)
				require.NoError(t, driveErr, "exact replay is idempotent")
				require.Equal(t, credited, node.w.root())
			}
			a.restart()
			b.restart()
			require.Equal(t, credited, a.root(), "cold reconstructed trie retains credit")
			require.Equal(t, credited, b.root())
			for node, tr := range map[*sp223World]convergenceTransition{a: first, b: second} {
				fixture := fa
				if node == b {
					fixture = fb
				}
				owner, ownerErr := NewNativeConvergenceRecordOwner(family, fixture.owner.gate, 3)
				require.NoError(t, ownerErr)
				x71NativeReceivingWorld(t, node, map[string]ConvergenceFamilyOwner{family: owner})
				_, progress, observeErr := node.records.observe(tr)
				require.NoError(t, observeErr)
				require.Equal(t, byte(1), progress.bitmap[0]&1)
			}
			// A reorganisation after cold restart restores the state before
			// consuming B. A new native finality owner can now open B and a
			// newly built phase driver must re-credit it from canonical proof.
			require.Equal(t, na.preB, nb.preB)
			require.NoError(t, a.store.RecreateTrie(holders.NewDefaultRootHashesHolder(na.preB)))
			require.NoError(t, b.store.RecreateTrie(holders.NewDefaultRootHashesHolder(nb.preB)))
			for _, stale := range []*x71TwoNodeConsumer{na, nb} {
				// A cold process cannot reuse the pre-restart execution
				// context. Poison it so a mutant that calls the old driver
				// after this point is visibly refused.
				stale.host.args.Block = &sp223Block{}
				root, journal := stale.w.root(), stale.w.store.JournalLen()
				_, _, staleErr := stale.drivers.Drive(input, sp238AcknowledgePrice)
				require.Error(t, staleErr, "pre-restart consumer has no executing block")
				require.Equal(t, root, stale.w.root())
				require.Equal(t, journal, stale.w.store.JournalLen())
			}
			ownerA, err := NewNativeConvergenceRecordOwner(family, fa.owner.gate, 3)
			require.NoError(t, err)
			ownerB, err := NewNativeConvergenceRecordOwner(family, fb.owner.gate, 3)
			require.NoError(t, err)
			rebuiltA := x71TwoNodeFirstConsumer(t, a, ownerA, ack, family, phase, false)
			rebuiltB := x71TwoNodeFirstConsumer(t, b, ownerB, ack, family, phase, false)
			require.Equal(t, preCredit, a.root(), "new B import restores the pre-credit root")
			require.Equal(t, preCredit, b.root())
			for _, node := range []*x71TwoNodeConsumer{rebuiltA, rebuiltB} {
				beforeReplay, journal := node.w.root(), node.w.store.JournalLen()
				_, _, driveErr := node.drivers.Drive(broken, sp238AcknowledgePrice)
				require.Error(t, driveErr, "rebuilt consumer must refuse a mutated canonical witness")
				require.Equal(t, beforeReplay, node.w.root())
				require.Equal(t, journal, node.w.store.JournalLen())
				_, _, driveErr = node.drivers.Drive(input, sp238AcknowledgePrice)
				require.NoError(t, driveErr, "rebuilt first consumer must re-credit canonical B")
				require.Equal(t, credited, node.w.root(), "rebuilt first consumer reproduces the retained root")
				_, _, driveErr = node.drivers.Drive(input, sp238AcknowledgePrice)
				require.NoError(t, driveErr, "rebuilt first consumer must accept exact replay")
				require.Equal(t, credited, node.w.root(), "rebuilt first consumer cannot double credit")
			}
		})
	}
}

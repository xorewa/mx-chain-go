package processing

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// C9 round 4 (C16 live 24-node run on d3b60a97d6e9, validator18 and
// validator1, epoch 6): on a persisted shard start the registry snapshot of
// an expired window origin is unknown whenever an ancestor header of the
// settled head is not in this node's storage (a node shuffled into the shard
// never stored the shard's earlier headers). The advance then holds the
// window. Between holds, an occasional advance is overtaken by the settled
// selection and is deferred. A hold is a completed snapshot at the given
// selection, so it ends the deferral episode: a later deferral must not be
// measured from a deferral that came before the hold. Only deferrals that
// continue for more than one certificate validity are a window fault.
func TestQualC9R4HoldEndsSettledDeferral(t *testing.T) {
	for _, separate := range []bool{false, true} {
		name := "legacy"
		if separate {
			name = "separate"
		}
		t.Run(name+"/deferral-hold-deferral", func(t *testing.T) {
			r := newQualC9R4Run(t, separate)
			r.advanceDeferred(t, 0)
			require.Equal(t, r.frontier(0), r.n.source.settledDeferredSince)

			// An ancestor header of the settled head is absent from this
			// node's storage, as below a shuffled-in node's join nonce.
			r.removeAncestor(t)
			r.n.source.persistedRegistrySelect = r.selection(1, false)
			require.NoError(t, r.n.source.AdvanceNativeWindow(r.headers[1], r.hashes[1]), "an unknown snapshot holds")
			require.Equal(t, r.frontierBefore, r.n.source.windowFrontier, "the hold keeps the frontier")
			assert.Zero(t, r.n.source.settledDeferredSince, "the completed snapshot ended the deferral episode")

			require.NoError(t, r.n.source.AdvanceNativeWindow(r.headers[2], r.hashes[2]))
			r.n.source.persistedRegistrySelect = r.selection(2, true)
			require.NoError(t, r.n.source.AdvanceNativeWindow(r.headers[2], r.hashes[2]),
				"a deferral after a hold starts a new episode, not a window fault")
			require.Equal(t, r.frontier(2), r.n.source.settledDeferredSince)
			r.requireRetained(t)
		})
		t.Run(name+"/continuous-deferral-still-faults", func(t *testing.T) {
			r := newQualC9R4Run(t, separate)
			r.advanceDeferred(t, 0)
			r.n.source.persistedRegistrySelect = r.selection(2, true)
			err := r.n.source.AdvanceNativeWindow(r.headers[2], r.hashes[2])
			require.ErrorContains(t, err, "settled selection kept advancing past every given settled header for more than the certificate validity")
			r.requireRetained(t)
		})
	}
}

type qualC9R4Run struct {
	n              *qualC9R2Node
	headers        []data.HeaderHandler
	hashes         [][]byte
	frontierBefore uint64
}

// newQualC9R4Run pins the origin and stores three later settled headers whose
// times are more than one validity apart, each beyond the origin's expiry.
func newQualC9R4Run(t *testing.T, separate bool) *qualC9R4Run {
	n := qualC9R2PersistedNode(t, separate)
	source := n.source
	require.NoError(t, source.PinNativeWindowRecord(n.headerUnit, n.origin, n.originHash, n.originRaw, nil, nil))
	require.NoError(t, source.PinNativeWindowRecord(dataRetriever.ProofsUnit, n.origin, n.originHash, n.proof, nil, nil))
	step := source.windowValidity/1000 + 1
	round := n.settled.GetRound() + step + 1
	r := &qualC9R4Run{n: n, frontierBefore: source.windowFrontier}
	prev, prior := n.settledHash, n.settledResult.BaseExecutionResult
	for i := uint64(0); i < 3; i++ {
		hash, header, result := n.store(t, n.settled.GetNonce()+1+i, round+i*step, prev, prior)
		r.headers, r.hashes = append(r.headers, header), append(r.hashes, hash)
		prev, prior = hash, result.BaseExecutionResult
	}
	require.Greater(t, r.frontier(0)-n.origin.(*block.HeaderV3).TimestampMs, source.windowValidity, "the origin is expired at every settled header")
	require.Greater(t, r.frontier(2)-r.frontier(0), source.windowValidity, "the deferrals span more than one validity")
	source.stopNode = func(string) { t.Fatal("no stop expected") }
	source.parkNativeWindow = func() {}
	return r
}

func (r *qualC9R4Run) frontier(i int) uint64 {
	return r.headers[i].(*block.HeaderV3).TimestampMs
}

// selection is the fork detector's settled selection: header i, or one block
// past it (the given header was overtaken).
func (r *qualC9R4Run) selection(i int, advanced bool) func() (uint64, []byte, uint64) {
	nonce, hash := r.headers[i].GetNonce(), r.hashes[i]
	if advanced {
		nonce, hash = nonce+1, r.n.source.hasher.Compute("labelled synthetic newer settled header")
	}
	return func() (uint64, []byte, uint64) { return nonce, hash, 0 }
}

func (r *qualC9R4Run) advanceDeferred(t *testing.T, i int) {
	r.n.source.persistedRegistrySelect = r.selection(i, true)
	require.NoError(t, r.n.source.AdvanceNativeWindow(r.headers[i], r.hashes[i]), "an overtaken advance is deferred")
	require.Equal(t, r.frontierBefore, r.n.source.windowFrontier)
}

func (r *qualC9R4Run) removeAncestor(t *testing.T) {
	headers, err := r.n.source.storage.GetStorer(r.n.headerUnit)
	require.NoError(t, err)
	require.NoError(t, headers.RemoveFromCurrentEpoch(r.n.originHash))
}

func (r *qualC9R4Run) requireRetained(t *testing.T) {
	require.Nil(t, r.n.source.windowFault)
	for unit, raw := range r.n.retained() {
		var got []byte
		var err error
		if r.n.source.windowStore != nil {
			epoch := r.n.origin.GetEpoch()
			got, err = r.n.source.windowStore.read(unit, r.n.originHash, &epoch)
		} else {
			got, err = r.n.source.retention.read(unit, 2, r.n.originHash)
		}
		require.NoError(t, err, "the expired origin stays held (unit %v)", unit)
		require.Equal(t, raw, got)
	}
}

package processing

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	converter "github.com/multiversx/mx-chain-core-go/data/typeConverters/uint64ByteSlice"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon/statusHandler"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// Lane J2, item 2: OQ-1 (B), owner entry 337 item 2, at the one policy point
// (drwaInitialHistoryAvailability.go). SYNTHETIC TEST-ONLY chain (entry 253)
// over the real cursor, checkpoint, header validator and native stores.

type j2Node struct {
	source *drwaFinalityEvidence
	stops  []string
	status []string
}

// j2Start is one node process over the chain's stores (a restart reopens the
// same native and retention stores) with its stop channel and status metric.
func j2Start(t *testing.T, c *jChain) *j2Node {
	n := &j2Node{source: c.newSource()}
	n.source.stopNode = func(description string) { n.stops = append(n.stops, description) }
	n.source.statusHandler = &statusHandler.AppStatusHandlerStub{SetStringValueHandler: func(key, value string) {
		if key == metricDRWANativeHistoryStatus {
			n.status = append(n.status, value)
		}
	}}
	require.NoError(t, n.source.loadInitialHistoryDegraded())
	return n
}

func (n *j2Node) lastStatus() string {
	if len(n.status) == 0 {
		return ""
	}
	return n.status[len(n.status)-1]
}

func j2Label(mode uint8) []byte {
	switch mode {
	case initialNativeState:
		return initialCheckpointStateSemantics
	case initialNativeOwnShard:
		return initialCheckpointOwnShardSemantics
	}
	return initialCheckpointCanonicalSemantics
}

func (c *jChain) j2RemoveHeader(n uint64) []byte {
	units, err := c.storage.GetStorer(dataRetriever.GetHeadersDataUnit(0))
	require.NoError(c.t, err)
	raw, err := units.Get(c.hashes[n])
	require.NoError(c.t, err)
	require.NoError(c.t, units.Remove(c.hashes[n]))
	return raw
}

func (c *jChain) j2PutHeader(n uint64, raw []byte) {
	require.NoError(c.t, c.storage.Put(dataRetriever.GetHeadersDataUnit(0), c.hashes[n], raw))
}

func (c *jChain) j2Marker(walk string) []byte {
	raw, err := c.retention.Get(initialHistoryDegradedKey(walk))
	if errors.Is(err, storage.ErrKeyNotFound) {
		return nil
	}
	require.NoError(c.t, err)
	return raw
}

func j2NotHeldFault(t *testing.T, err error) {
	t.Helper()
	require.ErrorIs(t, err, drwa.ErrInitialHistoryUnavailable)
	require.ErrorIs(t, err, vm.ErrDRWAExecution)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err), "never a public refusal")
	require.NotErrorIs(t, err, vm.ErrDRWANativeWorkPending, "not pending: the node stops")
	require.Contains(t, err.Error(), "DRWA node configuration: INITIAL native history not held")
}

// Without a checkpoint and without the full history the node is degraded and
// stops; a restart stays degraded; operator-supplied history is verified by
// the next INITIAL walk, which writes the checkpoint and clears the marker.
func TestQualClaudeJ2OQ1WithoutCheckpointHistoryNotHeld(t *testing.T) {
	for _, mode := range []uint8{initialNativeCanonical, initialNativeState} {
		t.Run(fmt.Sprint("mode-", mode), func(t *testing.T) {
			c := newJChain(t, 3)
			c.extend(60, 2, 0)
			c.catchUp(0)
			walk, label := initialHistoryWalkName(mode), j2Label(mode)
			pruned := c.j2RemoveHeader(7) // below every target: old history this node lost
			node := j2Start(t, c)
			r := c.run(node.source, c.target(1), mode, nil, label)
			j2NotHeldFault(t, r.err)
			require.Len(t, node.stops, 1, "the node stops at once")
			require.Contains(t, node.stops[0], "OQ-1 B")
			require.Equal(t, nativeHistoryStatusDegraded, node.lastStatus())
			require.NotNil(t, c.j2Marker(walk), "the degraded marker is persisted")
			require.Nil(t, c.checkpoint(node.source, c.target(1), mode, label), "no checkpoint without a completed walk")

			// Restart, history still not supplied: degraded at once, stops
			// again at the next INITIAL operation.
			node = j2Start(t, c)
			require.Equal(t, nativeHistoryStatusDegraded, node.lastStatus(), "a restart publishes the persisted state")
			r = c.run(node.source, c.target(1), mode, nil, label)
			j2NotHeldFault(t, r.err)
			require.Len(t, node.stops, 1)

			// The operator copies the raw history from another node.
			c.j2PutHeader(7, pruned)
			node = j2Start(t, c)
			require.Equal(t, nativeHistoryStatusDegraded, node.lastStatus())
			r = c.run(node.source, c.target(1), mode, nil, label)
			require.NoError(t, r.err, "the node verifies the supplied history itself")
			require.Empty(t, node.stops)
			require.NotNil(t, c.checkpoint(node.source, c.target(1), mode, label), "checkpoint written")
			require.Nil(t, c.j2Marker(walk), "marker cleared")
			require.Equal(t, nativeHistoryStatusOK, node.lastStatus())
			node = j2Start(t, c)
			require.Empty(t, node.status, "a restart after verification is not degraded")
		})
	}
}

// With this node's checkpoint the walk proceeds even though every header
// below the checkpoint was pruned (entry 292 retention unchanged).
func TestQualClaudeJ2OQ1WithCheckpointProceedsAfterPruning(t *testing.T) {
	c := newJChain(t, 4)
	c.extend(80, 2, 0)
	c.catchUp(0)
	node := j2Start(t, c)
	label := initialCheckpointStateSemantics
	require.NoError(t, c.run(node.source, c.target(1), initialNativeState, nil, label).err)
	cp := c.checkpoint(node.source, c.target(1), initialNativeState, label)
	require.NotNil(t, cp)
	require.Greater(t, cp.XNonce, uint64(10))
	for k := uint64(1); k < cp.XNonce; k++ {
		c.j2RemoveHeader(k)
	}
	c.extend(3, 0, 0)
	node = j2Start(t, c)
	r := c.run(node.source, c.target(1), initialNativeState, nil, label)
	require.NoError(t, r.err)
	require.Empty(t, node.stops)
	require.Empty(t, node.status)
	require.Nil(t, c.j2Marker(drwa.InitialHistoryWalkState))
}

// Tampered supplied history is node-local corruption (coordinator ruling on
// item 2, entry 326): the node stops, keeps its marker, and no checkpoint is
// written; it never fails and retries forever.
func TestQualClaudeJ2OQ1TamperedSuppliedHistoryRefused(t *testing.T) {
	c := newJChain(t, 5)
	c.extend(40, 2, 0)
	c.catchUp(0)
	label := initialCheckpointCanonicalSemantics
	pruned := c.j2RemoveHeader(9)
	node := j2Start(t, c)
	j2NotHeldFault(t, c.run(node.source, c.target(1), initialNativeCanonical, nil, label).err)

	tampered := bytes.Clone(pruned)
	tampered[len(tampered)-1] ^= 0x01
	c.j2PutHeader(9, tampered)
	node = j2Start(t, c)
	r := c.run(node.source, c.target(1), initialNativeCanonical, nil, label)
	require.ErrorIs(t, r.err, drwa.ErrInitialHistoryCorrupt)
	require.NotErrorIs(t, r.err, drwa.ErrInitialHistoryUnavailable)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(r.err))
	require.NotErrorIs(t, r.err, vm.ErrDRWANativeWorkPending, "final when reached: never pending and retried")
	require.Len(t, node.stops, 1, "the node stops")
	require.Contains(t, node.stops[0], "corrupt")
	require.Nil(t, c.checkpoint(node.source, c.target(1), initialNativeCanonical, label))
	require.NotNil(t, c.j2Marker(drwa.InitialHistoryWalkCanonical), "still degraded")
	require.Equal(t, nativeHistoryStatusDegraded, node.lastStatus())

	// A different valid-looking header at the nonce index (another fork's
	// record) is refused too.
	c.j2PutHeader(9, pruned)
	require.NoError(t, c.storage.Put(dataRetriever.GetHdrNonceHashDataUnit(0),
		converter.NewBigEndianConverter().ToByteSlice(9), c.hashes[10]))
	node = j2Start(t, c)
	r = c.run(node.source, c.target(1), initialNativeCanonical, nil, label)
	require.ErrorIs(t, r.err, drwa.ErrInitialHistoryCorrupt)
	require.Len(t, node.stops, 1)
	require.Nil(t, c.checkpoint(node.source, c.target(1), initialNativeCanonical, label))
	require.NotNil(t, c.j2Marker(drwa.InitialHistoryWalkCanonical))
}

// A committed historical root whose trie nodes this node no longer holds is
// history not held; the executed predecessor's own root is not (it is the
// current state: the upstream missing-trie-node path keeps it).
func TestQualClaudeJ2OQ1PrunedHistoricalRoot(t *testing.T) {
	c := newJChain(t, 6)
	c.extend(30, 2, 0)
	c.catchUp(0)
	label := initialCheckpointStateSemantics
	binding := c.target(1)
	missing := func(root []byte) error {
		return core.NewGetNodeFromDBErrWithKey(root, errors.New("key not found"), "trie")
	}
	for _, tc := range []struct {
		name    string
		root    []byte
		notHeld bool
	}{{"historical root", c.roots[11], true}, {"predecessor root", binding.Root, false}} {
		t.Run(tc.name, func(t *testing.T) {
			node := j2Start(t, c)
			verify := func(root []byte, _ bool) error {
				if bytes.Equal(root, tc.root) {
					return missing(root)
				}
				return nil
			}
			var err error
			for range 1000 {
				err = node.source.meteredInitialNativeHistory(binding, initialNativeState, verify, nil, label)
				if !errors.Is(err, vm.ErrDRWANativeWorkPending) {
					break
				}
			}
			node.source.initialNativeCursor = nil
			require.Error(t, err)
			require.True(t, core.IsGetNodeFromDBError(vm.DRWAOriginalError(err)) || errors.Is(err, drwa.ErrInitialHistoryUnavailable))
			if tc.notHeld {
				j2NotHeldFault(t, err)
				require.Len(t, node.stops, 1)
				require.NoError(t, c.retention.Remove(initialHistoryDegradedKey(drwa.InitialHistoryWalkState)))
				return
			}
			require.NotErrorIs(t, err, drwa.ErrInitialHistoryUnavailable)
			require.Empty(t, node.stops)
		})
	}
}

// A corrupt checkpoint is a local record fault: the node stops (resync).
func TestQualClaudeJ2OQ1CorruptCheckpointStops(t *testing.T) {
	c := newJChain(t, 7)
	c.extend(50, 2, 0)
	c.catchUp(0)
	label := initialCheckpointCanonicalSemantics
	node := j2Start(t, c)
	require.NoError(t, c.run(node.source, c.target(1), initialNativeCanonical, nil, label).err)
	identity, err := node.source.initialNativeCheckpointIdentity(c.target(1), initialNativeCanonical, label)
	require.NoError(t, err)
	key := initialNativeCheckpointKey(identity)
	raw, err := c.retention.Get(key)
	require.NoError(t, err)
	var cp initialNativeCheckpoint
	require.NoError(t, json.Unmarshal(raw, &cp))
	cp.XNonce++ // the digest no longer matches
	corrupt, err := json.Marshal(&cp)
	require.NoError(t, err)
	require.NoError(t, c.retention.Put(key, corrupt))

	c.extend(1, 0, 0)
	node = j2Start(t, c)
	r := c.run(node.source, c.target(1), initialNativeCanonical, nil, label)
	require.ErrorIs(t, r.err, drwa.ErrInitialCheckpointCorrupt)
	require.Contains(t, r.err.Error(), "local DRWA record unavailable: INITIAL checkpoint digest")
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(r.err))
	require.Len(t, node.stops, 1)
	require.Contains(t, node.stops[0], "resynced")
	require.NotNil(t, c.j2Marker(drwa.InitialHistoryWalkCanonical))
}

// The policy changes no other error and stops nothing for it.
func TestQualClaudeJ2OQ1PolicyLeavesOtherErrors(t *testing.T) {
	stops := 0
	e := &drwaFinalityEvidence{stopNode: func(string) { stops++ }}
	for _, err := range []error{drwa.ErrFinalityImport, vm.DRWALocalRecordFault("selected history record", drwa.ErrFinalityImport),
		drwa.NativeWorkPending(drwa.ErrInitialHistoryIncomplete), vm.DRWALocalRecordFault("cursor")} {
		require.Equal(t, err, e.InitialHistoryUnavailable(drwa.InitialHistoryWalkCanonical, err))
	}
	require.Zero(t, stops)
	require.Nil(t, e.initialHistoryDegraded)
	// Absence outside the INITIAL cursor keeps its existing class.
	require.Equal(t, drwa.ErrFinalityImport, selectedHistoryD01.storageError(storage.ErrKeyNotFound))
	require.NotErrorIs(t, selectedHistoryRefusal.storageError(storage.ErrKeyNotFound), drwa.ErrInitialHistoryUnavailable)
	require.ErrorIs(t, selectedHistoryInitialCursor.storageError(storage.ErrKeyNotFound), drwa.ErrInitialHistoryUnavailable)
	require.NotErrorIs(t, selectedHistoryInitialCursor.storageError(errors.New("io")), drwa.ErrInitialHistoryUnavailable)
}

// Coordinator ruling on item 2: checkpoints extend block by block regardless
// of DRWA traffic. The per-block extension (process/drwa
// ExtendNativeInitialCheckpoints, run by beginDRWAFinalityImport for every
// executed block) invokes each INITIAL walk once per block. Here: a quiet
// period of 240 blocks, retention of 30 headers (older headers pruned), one
// walk invocation per mode per block; the INITIAL operation after it
// completes at once on the extending node, while a node that does not extend
// lost the history and stops. Work per idle block is bounded and measured.
func TestQualClaudeJ2QuietPeriodPerBlockExtension(t *testing.T) {
	const quiet, retained = 240, 30
	modes := []uint8{initialNativeCanonical, initialNativeState}
	verifyFor := func(mode uint8) func([]byte, bool) error {
		if mode == initialNativeCanonical {
			return nil
		}
		return func([]byte, bool) error { return nil }
	}
	for _, extend := range []bool{true, false} {
		t.Run(fmt.Sprint("per-block-extension-", extend), func(t *testing.T) {
			c := newJChain(t, 21)
			c.extend(20, 2, 0)
			c.catchUp(0)
			node := j2Start(t, c)
			for _, mode := range modes {
				require.NoError(t, c.run(node.source, c.target(1), mode, nil, j2Label(mode)).err, "verified once")
			}
			maxReads, earlyReads := 0, 0
			for b := 0; b < quiet; b++ {
				c.extend(1, 0, 0)
				if tip := uint64(len(c.headers) - 1); tip > retained {
					units, err := c.storage.GetStorer(dataRetriever.GetHeadersDataUnit(0))
					require.NoError(t, err)
					_ = units.Remove(c.hashes[tip-retained]) // entry 292 pruning
				}
				if !extend {
					continue
				}
				for _, mode := range modes {
					before := c.counting.headerGets
					err := node.source.meteredInitialNativeHistory(c.target(1), mode, verifyFor(mode), nil, j2Label(mode))
					require.NoError(t, err, "block %d mode %d: a caught-up node extends in one invocation", b, mode)
					maxReads = max(maxReads, c.counting.headerGets-before)
					if b < 20 {
						earlyReads = max(earlyReads, c.counting.headerGets-before)
					}
				}
			}
			for _, mode := range modes {
				r := c.run(node.source, c.target(1), mode, nil, j2Label(mode))
				if extend {
					cp := c.checkpoint(node.source, c.target(1), mode, j2Label(mode))
					require.NoError(t, r.err, "mode %d tip %d checkpoint %+v", mode, len(c.headers)-1, cp)
					require.Equal(t, 1, r.invocations, "the INITIAL operation after the quiet period: one attempt")
					continue
				}
				j2NotHeldFault(t, r.err)
			}
			if extend {
				require.Empty(t, node.stops)
				// Measured (entry 254 R2): the walk from P to the previous
				// block's checkpoint X = P-2 is 3 steps, each a header read and
				// at most one carrier read, plus the splice and parent checks.
				require.LessOrEqual(t, maxReads, 12, "bounded header reads per idle block per walk")
				require.Equal(t, earlyReads, maxReads, "work per idle block does not grow with the quiet period")
				t.Logf("quiet period %d blocks, retention %d: at most %d header reads per idle block per walk", quiet, retained, maxReads)
			} else {
				require.NotEmpty(t, node.stops)
			}
		})
	}
}

package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"
)

// F6: auto-balanced data tries (AutoBalanceDataTriesEnableEpoch = 1 in
// cmd/node/config/enableEpochs.toml) store a DRWA item at the hash of its
// key. The registration path reads requested the raw key, which is not the
// item's path there: the pending hold failed (CommitBlockProposalState
// refused, same nonce retried), the witness capture and the settlement root
// check could never succeed. The fixture's balanced geometry (s11) builds the
// same synthetic registration world on a balanced trie.
func f6Balanced(t *testing.T) {
	s11Geometries.Store(t, &s11Geometry{balanced: true})
	t.Cleanup(func() { s11Geometries.Delete(t) })
}

func TestQualClaudeF6PhysicalKeyRegistrationPaths(t *testing.T) {
	for _, balanced := range []bool{false, true} {
		name := "legacy"
		if balanced {
			name = "balanced"
		}
		t.Run(name, func(t *testing.T) {
			if balanced {
				f6Balanced(t)
			}
			w := newClaudeRegackPendingWorld(t)
			c := w.app()
			item := c.items[0]
			root, err := w.store.RootHash()
			require.NoError(t, err)

			// Pending path read (state reader): the item's own multi-node path.
			pendingRoot, accountProof, dataProof, err := c.paths.ReadRegistrationApplicationPaths(item.key, 65536)
			require.NoError(t, err)
			require.Equal(t, root, pendingRoot)
			require.GreaterOrEqual(t, len(dataProof), 2, "a multi-node data trie path")

			// Verification of that path: the logical key is accepted, a
			// different logical key is refused (native VerifyProof reads the
			// hashed and the raw key; the leaf key must match exactly).
			reader, err := NewResultAccountReader(ArgsResultAccountReader{StorageManager: &convergenceProofCache{nodes: make(map[string][]byte)},
				Marshaller: w.owner.args.Marshaller, Hasher: w.owner.args.Hasher,
				EnableEpochsHandler:  &recipientSourceEpochFlags{EnableEpochsHandler: w.owner.args.RecipientProofFlags, epoch: w.next.GetEpoch()},
				MaxTrieLevelInMemory: w.owner.args.RecipientProofTrieDepth})
			require.NoError(t, err)
			source := func(AccountItemWitness) ([]byte, interface{}, error) { return root, nil, nil }
			witness := AccountItemWitness{AccountProof: accountProof, DataProof: dataProof}
			value, err := reader.readFrom(source, core.SystemAccountAddress, item.key, witness, 65536)
			require.NoError(t, err)
			require.Equal(t, item.value, value)
			other := append(bytes.Clone(item.key[:len(item.key)-1]), item.key[len(item.key)-1]^1)
			_, err = reader.readFrom(source, core.SystemAccountAddress, other, witness, 65536)
			require.Error(t, err, "a proof of one item never proves another key")

			// Witness capture route (readRegistrationProofPath): the same path.
			captured, err := readRegistrationProofPath(reader, selectedRegistrationAck{key: item.key, expected: item.value},
				nativeRegistrationAppliedSource{hash: w.nextHash, nonce: w.next.GetNonce()}, root, 65536)
			require.NoError(t, err)
			require.Equal(t, dataProof, captured.dataProof)

			// The pending hold before the account commit: held, not refused.
			require.NoError(t, c.holdPendingItem(w.next, w.nextHash, w.nextRaw, root, item))
			require.NotNil(t, w.observer.selected)
		})
	}
}

// The existing registration owner suites, rerun on balanced data tries:
// prepare/commit, the settlement root check (verifyApplicationRoot, :568),
// reconcile, selection of the retained source and the terminal reads.
func TestQualClaudeF6BalancedRegistrationSuites(t *testing.T) {
	for name, suite := range map[string]func(*testing.T){
		"hold":            TestQualClaudeRegackSyntheticHoldPendingItemRefusals,
		"prepare":         TestQualClaudeRegackSyntheticPrepareAndCommitRefusals,
		"verifyRoot":      TestQualClaudeRegackSyntheticVerifyApplicationRoot,
		"reconcile":       TestQualClaudeRegackSyntheticReconcileRefusals,
		"dismissal":       TestQualClaudeRegackSyntheticReconcileDismissal,
		"selectRetained":  TestQualClaudeRegackSyntheticSelectRetained,
		"retainedHistory": TestQualClaudeRegackSyntheticSelectRetainedHistory,
		"terminal":        TestQualClaudeRegackSyntheticVerifyCurrentTerminal,
		"terminalRefs":    TestQualClaudeRegackSyntheticTerminalReferenceRefusals,
		"settled":         TestQualClaudeRegackSyntheticReadSettledApplication,
	} {
		t.Run(name, func(t *testing.T) {
			f6Balanced(t)
			suite(t)
		})
	}
}

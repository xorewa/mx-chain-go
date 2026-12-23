package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

func TestY08RecipientPendingRecordMonotone(t *testing.T) {
	hasher := blake2b.NewBlake2b()
	codec := &registrationRecords{marshaller: &marshal.GogoProtoMarshalizer{}, hasher: hasher, maxBytes: 4096}
	r := recipientPendingRecord{effect: hasher.Compute("effect"), envelopeHash: hasher.Compute("envelope"),
		originalHash: hasher.Compute("original"), source: bytes.Repeat([]byte{1}, 32), destination: bytes.Repeat([]byte{2}, 32),
		origin: SourceReceiptCoordinates{Shard: 1, Epoch: 2, Nonce: 3, Round: 4}, gasPrice: 3, retainedUnits: 100,
		dependencies: []recipientDependency{{head: hasher.Compute("a"), version: 4}}, reason: "CEB", phase: recipientEffectPending}
	raw, err := encodeRecipientPendingRecord(codec, r)
	require.NoError(t, err)
	read, err := decodeRecipientPendingRecord(codec, r.effect, raw)
	require.NoError(t, err)
	require.True(t, recipientPendingNext(*read, *read))
	terminal := *read
	terminal.phase = recipientEffectApplied
	terminal.outcomeHash = hasher.Compute("outcome")
	terminal.retainedUnits = 30
	require.False(t, recipientPendingNext(*read, terminal), "an unresolved exact dependency cannot reach a terminal state")
	terminal.dependencies = []recipientDependency{{head: hasher.Compute("a"), version: 4, queued: true, resolved: true}}
	require.False(t, recipientPendingNext(*read, terminal), "a terminal rewrite cannot claim promotion in the same transition")
	resolvedPrior := *read
	resolvedPrior.dependencies = terminal.dependencies
	require.True(t, recipientPendingNext(*read, resolvedPrior))
	require.True(t, recipientPendingNext(resolvedPrior, terminal))
	terminalRaw, err := encodeRecipientPendingRecord(codec, terminal)
	require.NoError(t, err)
	require.Equal(t, len(raw), len(terminalRaw), "terminal slot is reserved at PENDING")
	require.False(t, recipientPendingNext(terminal, *read))
	conflict := terminal
	conflict.phase = recipientEffectReturned
	require.False(t, recipientPendingNext(terminal, conflict))
	conflict = terminal
	conflict.dependencies = []recipientDependency{{head: hasher.Compute("b"), version: 4}}
	require.False(t, recipientPendingNext(*read, conflict))
	conflict = terminal
	conflict.retainedUnits = 101
	require.False(t, recipientPendingNext(*read, conflict))
	conflict = terminal
	conflict.reason = "PRICING"
	require.False(t, recipientPendingNext(*read, conflict))
	invalidDependency := *read
	invalidDependency.dependencies = []recipientDependency{{head: hasher.Compute("a"), version: 4, resolved: true}}
	_, err = encodeRecipientPendingRecord(codec, invalidDependency)
	require.Error(t, err, "an unqueued dependency cannot be marked resolved")
	resolved := *read
	resolved.dependencies = []recipientDependency{{head: hasher.Compute("a"), version: 4, queued: true, resolved: true}}
	resolvedRaw, err := encodeRecipientPendingRecord(codec, resolved)
	require.NoError(t, err)
	decodedResolved, err := decodeRecipientPendingRecord(codec, resolved.effect, resolvedRaw)
	require.NoError(t, err)
	require.True(t, decodedResolved.dependencies[0].resolved)
	reverted := *decodedResolved
	reverted.dependencies = []recipientDependency{{head: hasher.Compute("a"), version: 4, queued: true}}
	require.False(t, recipientPendingNext(*decodedResolved, reverted), "promotion cannot be forgotten")
	gate := &recipientPendingRecords{codec: codec}
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(gate.write(nil, 2, r)), "OQ4 defaults off")
}

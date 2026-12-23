package drwa

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// c17CommittedHolderDecision promotes one synthetic decision, commits it and
// opens the next block, in which the FINAL head is unchanged.
func c17CommittedHolderDecision(t *testing.T) (*claudeHolderWorld, HolderDecisionView, *HeaderTimeContext) {
	t.Helper()
	c := newClaudeHolderWorld(t, 0, true)
	_, view, _, b, ctx := c.firstFinal(HolderFinancialCrimeDecision)
	c.clock.End(ctx)
	c.n.commit(b)
	c.header = c.n.next(false)
	ctx = c.open(c.header)
	t.Cleanup(func() { c.clock.End(ctx) })
	return c, view, ctx
}

// c17HolderObservations replaces the open block's promotion observations
// through the importer's own log reader, as the native import does.
func c17HolderObservations(c *claudeHolderWorld, logs ...*vmcommon.LogEntry) {
	r := c.n.imp.holderPrior
	r.mut.Lock()
	defer r.mut.Unlock()
	r.active.retainPromotions([]*vmcommon.VMOutput{{Logs: logs}})
}

func c17FinalHeadLog(key, version, commitment, origin []byte) *vmcommon.LogEntry {
	return &vmcommon.LogEntry{Identifier: []byte(FinalHeadObservation), Address: core.SystemAccountAddress,
		Topics: [][]byte{bytes.Clone(key), bytes.Clone(version), bytes.Clone(commitment), bytes.Clone(origin)}}
}

// C17 (R58 coverage): an unchanged committed decision head is canonical only
// while this block's import observed at most one well-formed promotion for
// it. Two observations, or a malformed one, are the same refusal on every
// node; the state is never written.
func TestC17R58HolderCanonicalRefusesAmbiguousOrMalformedBlockObservations(t *testing.T) {
	c, view, ctx := c17CommittedHolderDecision(t)
	owner := c.writer.decision.owner().(*holderNativeClassOwner)
	raw, digest, err := c.n.imp.Final(view.Key)
	require.NoError(t, err)
	head, got, err := owner.canonical(ctx, view.Key)
	require.NoError(t, err, "control: the unchanged head is canonical")
	require.Equal(t, raw, got)
	require.Equal(t, digest, head.commitment)
	_, advanced, err := c.n.imp.holderPrior.currentPromotion(ctx, view.Key)
	require.NoError(t, err)
	require.False(t, advanced, "precondition: no promotion in this block")
	root, journal := qualSP224State(t, c.n.store)
	version := binary.BigEndian.AppendUint64(nil, 2)

	for _, tc := range []struct {
		name string
		logs []*vmcommon.LogEntry
	}{
		{"two observations of one key", []*vmcommon.LogEntry{
			c17FinalHeadLog(view.Key, version, digest, head.origin),
			c17FinalHeadLog(view.Key, version, digest, head.origin),
		}},
		{"short version", []*vmcommon.LogEntry{c17FinalHeadLog(view.Key, version[1:], digest, head.origin)}},
		{"short commitment", []*vmcommon.LogEntry{c17FinalHeadLog(view.Key, version, digest[1:], head.origin)}},
		{"short origin", []*vmcommon.LogEntry{c17FinalHeadLog(view.Key, version, digest, head.origin[1:])}},
	} {
		c17HolderObservations(c, tc.logs...)
		h, r, e := owner.canonical(ctx, view.Key)
		c17HolderObservations(c)
		require.Same(t, ErrHolderDecisionAdmission, e, tc.name)
		require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(e), tc.name)
		require.Empty(t, r, tc.name)
		require.Empty(t, h.commitment, tc.name)
	}
	_, _, err = owner.canonical(ctx, view.Key)
	require.NoError(t, err, "the block's genuine (empty) observation set is restored")
	after, at := qualSP224State(t, c.n.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, at)
}

// C17 (R58 coverage): under the native writer authority an unchanged
// retained decision head must itself carry a hash-size origin. A committed
// FINAL head whose origin is not hash-size is refused the same way on every
// node, before any success association is read.
func TestC17R58HolderCanonicalRefusesACommittedHeadWithoutAHashOrigin(t *testing.T) {
	c, view, ctx := c17CommittedHolderDecision(t)
	owner := c.writer.decision.owner().(*holderNativeClassOwner)
	_, _, err := owner.canonical(ctx, view.Key)
	require.NoError(t, err, "control")
	raw, _, err := c.n.imp.Final(view.Key)
	require.NoError(t, err)
	records := &pendingFinalRecords{codec: c.n.imp.records.codec}
	fields, err := records.codec.unframe(raw, 5)
	require.NoError(t, err)
	require.Len(t, fields[4], 32)
	short, err := records.encode(pendingFinalCandidate{key: fields[0], version: binary.BigEndian.Uint64(fields[1]),
		predecessor: fields[2], body: fields[3], origin: fields[4][:31]})
	require.NoError(t, err, "the generic FINAL grammar admits any non-empty origin")
	physical, err := records.key("final", view.Key)
	require.NoError(t, err)
	c.clock.End(ctx)
	qualRecordPut(t, c.n.store, physical, short)
	_, err = c.n.store.Commit()
	require.NoError(t, err)
	c.header = c.n.next(false)
	ctx = c.open(c.header)
	defer c.clock.End(ctx)
	current, _, err := c.n.imp.Final(view.Key)
	require.NoError(t, err)
	require.Equal(t, short, current, "precondition: the committed head is the short-origin record")
	associations := c.success.associations

	root, journal := qualSP224State(t, c.n.store)
	head, got, err := owner.canonical(ctx, view.Key)
	require.Same(t, ErrHolderDecisionAdmission, err)
	require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
	require.Empty(t, got)
	require.Empty(t, head.commitment)
	require.Equal(t, associations, c.success.associations, "no association is read")
	after, at := qualSP224State(t, c.n.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, at)
}

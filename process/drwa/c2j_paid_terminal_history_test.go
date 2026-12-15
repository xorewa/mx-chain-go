package drwa

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/testscommon"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// c2jSyntheticPaidTerminalSource is TEST ONLY. It models the two readbacks
// X40 must supply from its canonical retained index and continuation owner;
// it authenticates no network item and cannot be attached to a native route.
type c2jSyntheticPaidTerminalSource struct {
	index paidTerminalOriginalIndex
	items []paidTerminalOriginal
}

func (s *c2jSyntheticPaidTerminalSource) IsInterfaceNil() bool { return s == nil }
func (s *c2jSyntheticPaidTerminalSource) ReadPaidTerminalOriginalIndex(reconciliationSubject) (paidTerminalOriginalIndex, error) {
	return s.index, nil
}
func (s *c2jSyntheticPaidTerminalSource) ReadPaidTerminalOriginals(_ reconciliationSubject, index paidTerminalOriginalIndex) ([]paidTerminalOriginal, error) {
	if index.count != s.index.count || !bytes.Equal(index.proof, s.index.proof) {
		return nil, errPaidTerminalValueHistory
	}
	return s.items, nil
}

func c2jPaidTerminalFixture(t *testing.T, roots *rootLeafRecords, subject reconciliationSubject) (*paidTerminalValueHistory, *c2jSyntheticPaidTerminalSource) {
	t.Helper()
	c := roots.codec
	originalHash := c.hasher.Compute("TEST ONLY paid original")
	priceID := c.hasher.Compute("TEST ONLY retained price")
	destination := bytes.Repeat([]byte{2}, len(core.SystemAccountAddress))
	coordinates := SourceReceiptCoordinates{Shard: subject.locus, Epoch: 12, Nonce: 4, Round: 40}
	source := &directFTSourceRecord{
		identity: valueEffectIdentity{class: directFTKind, token: bytes.Clone(subject.token),
			effect: c.hasher.Compute("TEST ONLY paid effect"), commitment: c.hasher.Compute("TEST ONLY effect context")},
		origin: coordinates, destination: destination, cebEpoch: subject.epoch, quantity: big.NewInt(1),
		contextHash: c.hasher.Compute("TEST ONLY context"), fundingBinding: c.hasher.Compute("TEST ONLY funding binding"),
		nativePayloadDigest: originalHash, receiptIdentity: originalHash,
		priceIdentity: priceID, destinationGas: 1, successGas: 1, refundGas: 1, completionGas: 1,
	}
	source.roles.OriginalHash = originalHash
	source.roles.SourceShard = subject.locus
	source.roles.Sender = bytes.Repeat([]byte{1}, len(core.SystemAccountAddress))
	price := CarrierPrice{Source: 1, Destination: 1, Success: 1, Refund: 1, Completion: 1} // TEST ONLY gas units
	resultHash := c.hasher.Compute("TEST ONLY canonical settled result")
	item := paidTerminalOriginal{
		source: source,
		receipt: SourceReceipt{OriginalHash: originalHash, Payer: bytes.Repeat([]byte{1}, len(core.SystemAccountAddress)),
			RefundBeneficiary: make([]byte, len(core.SystemAccountAddress)), ChargedGas: 5,
			GasFinal: true, RefundKnown: true, Completed: true, Outcome: SourceReceiptSettled,
			Source: coordinates, Updated: SourceReceiptCoordinates{Shard: subject.locus, Epoch: 12, Nonce: 5, Round: 50}},
		funding:    &CarrierFundingState{Identity: priceID, Price: price, Legs: 1, Phase: CarrierTerminal, Outcomes: []byte{1}},
		target:     SourceReceiptCoordinates{Shard: 0, Epoch: 12, Nonce: 5, Round: 45},
		resultHash: resultHash, terminalProof: resultHash,
	}
	synthetic := &c2jSyntheticPaidTerminalSource{index: paidTerminalOriginalIndex{count: 1,
		proof: c.hasher.Compute("TEST ONLY complete original index")}, items: []paidTerminalOriginal{item}}
	coordinator := &testscommon.ShardsCoordinatorMock{CurrentShard: subject.locus, NoShards: 3,
		ComputeIdCalled: func(address []byte) uint32 {
			if bytes.Equal(address, destination) {
				return 0
			}
			return subject.locus
		}}
	reader, err := newPaidTerminalValueHistory(c, coordinator, synthetic)
	require.NoError(t, err)
	return reader, synthetic
}

func TestP3C9TerminalPaidHistoryReadback(t *testing.T) {
	store, roots, independent, observation := qualR50D4WriterFixture(t, "")
	paid, source := c2jPaidTerminalFixture(t, roots, observation.subject)
	got, err := paid.ReadPaidTerminalHistory(observation.subject)
	require.NoError(t, err)
	require.Equal(t, source.index.proof, got.CompleteProof)
	require.Len(t, got.Effects, 1)
	require.Equal(t, source.items[0].source.identity.effect, got.Effects[0].Identity)
	require.Equal(t, []uint32{0}, got.Effects[0].Targets)
	require.Equal(t, source.items[0].resultHash, got.Effects[0].TerminalProofs[0])
	settled := source.items[0]
	returnedHash := roots.codec.hasher.Compute("TEST ONLY canonical full return")
	source.items[0].receipt.Outcome = SourceReceiptReturned
	source.items[0].resultHash = nil
	source.items[0].returnHash, source.items[0].terminalProof = returnedHash, returnedHash
	returned, err := paid.ReadPaidTerminalHistory(observation.subject)
	require.NoError(t, err)
	require.Equal(t, returnedHash, returned.Effects[0].TerminalProofs[0])
	source.items[0] = settled

	clock := qualHeaderTimeOwner(t)
	ctx := qualGovernedContext(t, clock, 1, 105)
	clockSource := qualClockSource(clock, store)
	boundary, err := NewRollbackContainment(store)
	require.NoError(t, err)
	host := &pendingFinalTestHost{expected: map[string]bool{}}
	records := &pendingFinalRecords{codec: roots.codec, boundary: boundary, host: host}
	origin := roots.codec.hasher.Compute("TEST ONLY selected paid terminal operation")
	candidate, err := terminalReconciliationCandidate(records, independent.facts, observation, origin, 105)
	require.NoError(t, err)
	independent.expected = candidate
	raw, err := records.encode(candidate)
	require.NoError(t, err)
	host.expected[string(raw)] = true
	run := func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		out, e := stagePaidTerminalReconciliation(op, roots, clockSource, ctx, paid, independent, host,
			observation, origin, []byte("TEST ONLY independently authorized observation"))
		return []*vmcommon.VMOutput{out}, e
	}
	require.NoError(t, boundary.executeOwned(run))
	_, _, err = boundary.Commit()
	require.NoError(t, err)
	pending, err := records.key("pending", candidate.key)
	require.NoError(t, err)
	readback, err := records.read(pending)
	require.NoError(t, err)
	require.Equal(t, raw, readback)
	_, finalHash, err := records.final(candidate.key)
	require.NoError(t, err)
	require.Empty(t, finalHash, "a staged paid terminal record is not canonical final")
}

func TestP3C9TerminalPaidHistoryRefusals(t *testing.T) {
	_, err := newPaidTerminalValueHistory(nil, nil, nil)
	require.ErrorIs(t, err, errPaidTerminalValueHistory)
	store, roots, independent, observation := qualR50D4WriterFixture(t, "")
	paid, source := c2jPaidTerminalFixture(t, roots, observation.subject)
	_, err = (*paidTerminalValueHistory)(nil).ReadPaidTerminalHistory(observation.subject)
	require.ErrorIs(t, err, errPaidTerminalValueHistory)
	original := source.items[0]
	clock := qualHeaderTimeOwner(t)
	ctx := qualGovernedContext(t, clock, 1, 105)
	host := &pendingFinalTestHost{expected: map[string]bool{}}
	origin := roots.codec.hasher.Compute("TEST ONLY denied paid terminal")
	check := func(label string, expected error) {
		t.Helper()
		before, journal := qualSP224State(t, store)
		boundary, err := NewRollbackContainment(store)
		require.NoError(t, err)
		err = boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
			out, e := stagePaidTerminalReconciliation(op, roots, qualClockSource(clock, store), ctx, paid,
				independent, host, observation, origin, []byte("TEST ONLY independently authorized observation"))
			return []*vmcommon.VMOutput{out}, e
		})
		if expected != nil {
			require.ErrorIs(t, err, expected, label)
		} else {
			require.Error(t, err, label)
		}
		after, afterJournal := qualSP224State(t, store)
		require.Equal(t, before, after, label)
		require.Equal(t, journal, afterJournal, label)
	}

	source.index.count = 0 // false current zero while a paid original exists
	check("false zero", nil)
	source.index.count = 1
	source.items = nil
	check("missing terminal list", nil)
	source.items = []paidTerminalOriginal{original}
	source.items[0].receipt.Completed = false
	_, err = paid.ReadPaidTerminalHistory(observation.subject)
	require.ErrorIs(t, err, errPaidTerminalValueHistory, "incomplete receipt must refuse at the paid-history reader")
	check("missing outcome", errPaidTerminalValueHistory)
	source.items[0] = original
	source.items[0].funding = &CarrierFundingState{Identity: original.funding.Identity, Price: original.funding.Price,
		Legs: 1, Phase: CarrierOpen, Outcomes: []byte{0}}
	check("unpaid effect", nil)
	source.items[0] = original
	source.items[0].resultHash = nil
	check("missing result", nil)
	source.items[0] = original
	source.items[0].target.Shard = 2
	check("unmatched target", nil)
	source.items[0] = original
	observation.subject.cebHash = roots.codec.hasher.Compute("TEST ONLY stale CEB")
	check("stale CEB", nil)
	observation.subject.cebHash = independent.facts.requirement.subject.cebHash
	source.items[0] = original
	paid.source = nil
	check("missing paid source", nil)
	_, err = stagePaidTerminalReconciliation(nil, roots, nil, nil, paid, independent, host,
		observation, origin, nil)
	require.ErrorIs(t, err, errReconciliationReadback)
}

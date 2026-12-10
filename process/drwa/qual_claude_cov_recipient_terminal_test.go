package drwa

import (
	"bytes"
	"math"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	vmdata "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/stretchr/testify/require"
)

// claudeCovTerminalBaseline is a TEST ONLY detached native result shape for
// the terminal codec: it is not produced by a processor, not a member of any
// block and carries no admission. Only bindDirectFTTerminalResult's
// structural association with the decoded specimen is under test.
func claudeCovTerminalBaseline(s *claudeCovRecipientSpecimen, nonce uint64, data []byte) *smartContractResult.SmartContractResult {
	return &smartContractResult.SmartContractResult{Nonce: nonce, Value: big.NewInt(0), RcvAddr: bytes.Clone(s.sender),
		SndAddr: bytes.Clone(s.destination), Data: bytes.Clone(data), PrevTxHash: bytes.Clone(s.originalHash),
		OriginalTxHash: bytes.Clone(s.originalHash), GasPrice: s.tx.GasPrice, GasLimit: 1000, CallType: vmdata.DirectCall}
}

func TestQualClaudeCovRecipientBindDirectFTTerminalResult(t *testing.T) {
	s := newClaudeCovRecipientSpecimen(t)
	destination := SourceReceiptCoordinates{Shard: 1, Epoch: 1, Nonce: 9, Round: 10}
	limits := directFTTerminalLimits{dataBytes: 512, baselineBytes: 64}
	effect := s.decoded(t)

	settled := claudeCovTerminalBaseline(s, s.tx.Nonce+1, nil)
	raw, err := bindDirectFTTerminalResult(s.codec, effect, directFTSettlementResult, destination, settled, limits)
	require.NoError(t, err)
	want := directFTTerminalRecord{kind: directFTSettlementResult, effect: s.identity.effect, context: s.record.contextHash,
		destination: destination}
	expected, err := encodeDirectFTTerminal(s.codec, want, limits)
	require.NoError(t, err)
	require.Equal(t, expected, raw)
	decoded, err := decodeDirectFTTerminal(s.codec, raw, limits)
	require.NoError(t, err)
	require.Equal(t, want.effect, decoded.effect)
	require.Equal(t, want.context, decoded.context)
	require.Equal(t, destination, decoded.destination)
	require.Empty(t, decoded.baseline)

	// A refund carries the single native baseline Data and the source sender.
	baselineData := []byte("@75736572206572726f72")
	refund := claudeCovTerminalBaseline(s, s.tx.Nonce, baselineData)
	raw, err = bindDirectFTTerminalResult(s.codec, effect, directFTRefundResult, destination, refund, limits)
	require.NoError(t, err)
	decoded, err = decodeDirectFTTerminal(s.codec, raw, limits)
	require.NoError(t, err)
	require.Equal(t, directFTRefundResult, decoded.kind)
	require.Equal(t, baselineData, decoded.baseline)
	require.Equal(t, s.sender, decoded.refundTo)
	require.Equal(t, baselineData, refund.Data, "only the returned bytes carry the record; the baseline is unchanged")

	type call struct {
		effect   *recipientSourceEffectBinding
		kind     string
		dest     SourceReceiptCoordinates
		baseline *smartContractResult.SmartContractResult
		limits   directFTTerminalLimits
	}
	for _, tc := range []struct {
		name   string
		change func(c *call)
	}{
		{"no-effect", func(c *call) { c.effect = nil }},
		{"no-item", func(c *call) { c.effect.item = nil }},
		{"no-membership", func(c *call) { c.effect.item.membership = nil }},
		{"no-record", func(c *call) { c.effect.record = nil }},
		{"no-baseline", func(c *call) { c.baseline = nil }},
		{"membership-without-owner", func(c *call) { c.effect.item.membership.owner = nil }},
		{"membership-without-original", func(c *call) { c.effect.item.membership.original = nil }},
		{"executed-on-other-shard", func(c *call) { c.dest.Shard = 2 }},
		{"membership-of-other-producer", func(c *call) { c.effect.item.membership.producer = 2 }},
		{"other-effect", func(c *call) { c.effect.identity.effect = s.codec.hasher.Compute("other effect") }},
		{"other-commitment", func(c *call) { c.effect.identity.commitment = s.codec.hasher.Compute("other commitment") }},
		{"not-a-terminal-kind", func(c *call) { c.kind = "ordinary" }},
		{"settlement-with-refund-nonce", func(c *call) { c.baseline.Nonce = s.tx.Nonce }},
		{"data-over-limit", func(c *call) { c.limits = directFTTerminalLimits{dataBytes: 64, baselineBytes: 16} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := *s.m
			b := s.decoded(t)
			b.item.membership = &m
			c := &call{effect: b, kind: directFTSettlementResult, dest: destination,
				baseline: claudeCovTerminalBaseline(s, s.tx.Nonce+1, nil), limits: limits}
			tc.change(c)
			got, err := bindDirectFTTerminalResult(s.codec, c.effect, c.kind, c.dest, c.baseline, c.limits)
			require.ErrorIs(t, err, errValueEffectCompletion)
			require.Nil(t, got)
		})
	}
}

// boundDirectFTTerminalOriginal on the same decoded record: the accepted
// settlement and refund, and a refusal for each association it checks.
func TestQualClaudeCovRecipientBoundDirectFTTerminalOriginal(t *testing.T) {
	s := newClaudeCovRecipientSpecimen(t)
	destination := SourceReceiptCoordinates{Shard: 1, Epoch: 1, Nonce: 9, Round: 10}
	record := func(kind string) directFTTerminalRecord {
		r := directFTTerminalRecord{kind: kind, effect: bytes.Clone(s.identity.effect),
			context: bytes.Clone(s.record.contextHash), destination: destination}
		if kind == directFTRefundResult {
			r.baseline, r.refundTo = []byte("@6e6f"), bytes.Clone(s.sender)
		}
		return r
	}
	type call struct {
		record   directFTTerminalRecord
		source   directFTSourceRecord
		original transaction.Transaction
		hash     []byte
		result   smartContractResult.SmartContractResult
		dest     SourceReceiptCoordinates
	}
	fresh := func(kind string) *call {
		nonce := s.tx.Nonce + 1
		if kind == directFTRefundResult {
			nonce = s.tx.Nonce
		}
		return &call{record: record(kind), source: *s.record, original: *s.tx, hash: bytes.Clone(s.originalHash),
			result: *claudeCovTerminalBaseline(s, nonce, nil), dest: destination}
	}
	bound := func(c *call) bool {
		return boundDirectFTTerminalOriginal(c.record, &c.source, &c.original, c.hash, &c.result, c.dest)
	}
	require.True(t, bound(fresh(directFTSettlementResult)))
	require.True(t, bound(fresh(directFTRefundResult)))
	other := bytes.Repeat([]byte{0x6a}, 32)
	for _, kind := range []string{directFTSettlementResult, directFTRefundResult} {
		for _, tc := range []struct {
			name   string
			change func(c *call)
		}{
			{"other-kind", func(c *call) { c.record.kind = "ordinary" }},
			{"other-class", func(c *call) { c.source.identity.class = "SUPPLY" }},
			{"guarded-source", func(c *call) { c.source.roles.Guarded = true }},
			{"relayed-source", func(c *call) { c.source.roles.Relayed = true }},
			{"source-guardian", func(c *call) { c.source.roles.Guardian = other }},
			{"source-relayer", func(c *call) { c.source.roles.Relayer = other }},
			{"fee-payer-not-sender", func(c *call) { c.source.roles.FeePayer = other }},
			{"other-original-hash", func(c *call) { c.hash = s.codec.hasher.Compute("other original") }},
			{"original-other-sender", func(c *call) { c.original.SndAddr = other }},
			{"original-other-receiver", func(c *call) { c.original.RcvAddr = other }},
			{"original-guardian", func(c *call) { c.original.GuardianAddr = other }},
			{"original-relayer", func(c *call) { c.original.RelayerAddr = other }},
			{"record-other-effect", func(c *call) { c.record.effect = s.codec.hasher.Compute("other effect") }},
			{"record-other-context", func(c *call) { c.record.context = s.codec.hasher.Compute("other context") }},
			{"result-other-original", func(c *call) { c.result.OriginalTxHash = other }},
			{"result-other-previous", func(c *call) { c.result.PrevTxHash = other }},
			{"result-other-sender", func(c *call) { c.result.SndAddr = other }},
			{"result-other-receiver", func(c *call) { c.result.RcvAddr = other }},
			{"original-without-value", func(c *call) { c.original.Value = nil }},
			{"original-with-value", func(c *call) { c.original.Value = big.NewInt(1) }},
			{"result-without-value", func(c *call) { c.result.Value = nil }},
			{"result-with-value", func(c *call) { c.result.Value = big.NewInt(1) }},
			{"result-async-call", func(c *call) { c.result.CallType = vmdata.AsynchronousCallBack }},
			{"result-other-gas-price", func(c *call) { c.result.GasPrice++ }},
			{"record-other-destination", func(c *call) { c.record.destination.Nonce++ }},
			{"executed-on-source-shard", func(c *call) {
				c.dest.Shard = c.source.origin.Shard
				c.record.destination.Shard = c.source.origin.Shard
			}},
			{"result-nonce", func(c *call) { c.result.Nonce += 2 }},
		} {
			t.Run(kind+"/"+tc.name, func(t *testing.T) {
				c := fresh(kind)
				tc.change(c)
				require.False(t, bound(c))
			})
		}
	}
	// Settlement: the original nonce cannot overflow into the result nonce.
	c := fresh(directFTSettlementResult)
	c.original.Nonce, c.result.Nonce = math.MaxUint64, 0
	require.False(t, bound(c))
	// Refund: the envelope must name the source sender.
	c = fresh(directFTRefundResult)
	c.record.refundTo = other
	require.False(t, bound(c))
}

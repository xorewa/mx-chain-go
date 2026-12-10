package drwa

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/stretchr/testify/require"
)

// decodeSourceEffect: the accepted detached specimen is decoded by the sole
// F6 decoder into exactly the record's identity, roles and retained funding
// context. Each refusal changes one input of the same specimen.
func TestQualClaudeCovRecipientDecodeSourceEffect(t *testing.T) {
	s := newClaudeCovRecipientSpecimen(t)
	input := s.undecoded()
	got, err := s.m.decodeSourceEffect(input, s.codec, s.domain, s.token, s.destination, s.amount)
	require.NoError(t, err)
	require.NotSame(t, input, got)
	require.Equal(t, s.identity, got.identity)
	require.Equal(t, s.m.origin, got.origin)
	require.Equal(t, s.destination, got.destination)
	require.Equal(t, s.record.roles, got.roles)
	require.Equal(t, s.record, got.record)
	require.Equal(t, recipientSourceFundingContext{binding: s.record.fundingBinding, priceIdentity: s.record.priceIdentity,
		destination: s.price.Destination, success: s.price.Success, refund: s.price.Refund, completion: s.price.Completion},
		got.fundingContext)
	require.Same(t, input.item, got.item)
	require.Same(t, input.member, got.member)
	require.Same(t, input.funding, got.funding)
	require.Same(t, input.receipt, got.receipt)
	// The caller's binding is not rewritten: only the returned copy is verified.
	require.Empty(t, input.identity.effect)
	require.Nil(t, input.record)
	require.Empty(t, input.origin)

	otherHash := s.codec.hasher.Compute("synthetic-specimen/another original")
	otherKey, err := directFTSourceRecordKey(s.codec, otherHash)
	require.NoError(t, err)
	type call struct {
		m                           *recipientNativeOriginal
		b                           *recipientSourceEffectBinding
		codec                       *registrationRecords
		domain, token, dest, amount []byte
	}
	for _, tc := range []struct {
		name   string
		change func(c *call)
	}{
		{"nil-membership", func(c *call) { c.m = nil }},
		{"no-owner", func(c *call) { c.m.owner = nil }},
		{"no-projection", func(c *call) { c.m.projection = nil }},
		{"no-executed-header", func(c *call) { c.m.projection = &canonicalResultProjection{} }},
		{"no-original", func(c *call) { c.m.original = nil }},
		{"nil-binding", func(c *call) { c.b = nil }},
		{"no-item", func(c *call) { c.b.item = nil }},
		{"item-of-other-membership", func(c *call) {
			other := *c.m
			c.b.item.membership = &other
		}},
		{"item-not-system-account", func(c *call) { c.b.item.account = bytes.Clone(s.sender) }},
		{"nil-codec", func(c *call) { c.codec = nil }},
		{"codec-without-hasher", func(c *call) {
			copyCodec := *c.codec
			copyCodec.hasher = nil
			c.codec = &copyCodec
		}},
		{"empty-amount", func(c *call) { c.amount = nil }},
		{"amount-over-physical-limit", func(c *call) { c.amount = bytes.Repeat([]byte{1}, s.limits.amountBytes+1) }},
		{"payload-digest-width", func(c *call) { c.b.nativePayloadDigest = c.b.nativePayloadDigest[1:] }},
		{"item-key-of-other-original", func(c *call) { c.b.item.key = otherKey }},
		{"record-of-other-domain", func(c *call) { c.domain = s.codec.hasher.Compute("synthetic-specimen/other domain") }},
		{"record-under-smaller-physical-limit", func(c *call) { c.b.physicalLimits = directFTRecordLimits{recordBytes: 64, amountBytes: 16} }},
		{"origin-not-executed-header", func(c *call) {
			moved := *s.executed
			moved.Nonce++
			c.m.projection = &canonicalResultProjection{executedHeader: &moved}
		}},
		{"record-of-other-original", func(c *call) {
			// The key is that of the claimed original, the record is not.
			c.m.originalHash = otherHash
			c.b.item.key = otherKey
		}},
		{"other-token", func(c *call) { c.token = []byte("OTHER-abcdef") }},
		{"other-destination", func(c *call) { c.dest = bytes.Repeat([]byte{0x63}, 32) }},
		{"other-payload-digest", func(c *call) { c.b.nativePayloadDigest = s.codec.hasher.Compute("other payload") }},
		{"other-quantity", func(c *call) { c.amount = []byte{0x05} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := *s.m
			b := s.undecoded()
			b.item.membership = &m
			c := &call{m: &m, b: b, codec: s.codec, domain: s.domain, token: s.token, dest: s.destination, amount: s.amount}
			tc.change(c)
			got, err := c.m.decodeSourceEffect(c.b, c.codec, c.domain, c.token, c.dest, c.amount)
			require.ErrorIs(t, err, ErrFinalityImport)
			require.Nil(t, got)
		})
	}
}

// bindsSourceEffect: the decoded specimen binds the exact original, its
// native role facts, the pending receipt of the fee payer and the retained
// funding/member accounting. Each refusal changes one input.
func TestQualClaudeCovRecipientBindsSourceEffect(t *testing.T) {
	s := newClaudeCovRecipientSpecimen(t)
	require.True(t, s.m.bindsSourceEffect(s.decoded(t), s.token, s.destination, s.source, s.codec, s.effects, s.funding))

	type call struct {
		m           *recipientNativeOriginal
		b           *recipientSourceEffectBinding
		token, dest []byte
		source      nativeValidation.NativeValidationSource
		funding     *CarrierFunding
	}
	otherPayerReceipt, err := encodeSourceReceipt(s.codec, SourceReceipt{OriginalHash: s.originalHash, Payer: s.destination,
		RefundBeneficiary: make([]byte, len(core.SystemAccountAddress)), Outcome: SourceReceiptPending,
		Source: receiptCoordinatesOf(s.executed), Updated: receiptCoordinatesOf(s.executed)})
	require.NoError(t, err)
	for _, tc := range []struct {
		name   string
		change func(c *call)
	}{
		{"nil-membership", func(c *call) { c.m = nil }},
		{"nil-binding", func(c *call) { c.b = nil }},
		{"no-item", func(c *call) { c.b.item = nil }},
		{"item-of-other-membership", func(c *call) {
			other := *c.m
			c.b.item.membership = &other
		}},
		{"empty-record", func(c *call) { c.b.item.record = nil }},
		{"item-not-system-account", func(c *call) { c.b.item.account = bytes.Clone(s.sender) }},
		{"empty-key", func(c *call) { c.b.item.key = nil }},
		{"no-hasher", func(c *call) { c.source.Hasher = nil }},
		{"no-version-checker", func(c *call) { c.source.VersionChecker = nil }},
		{"no-original", func(c *call) { c.m.original = nil }},
		{"other-origin", func(c *call) { c.b.origin = s.codec.hasher.Compute("other origin") }},
		{"other-destination-argument", func(c *call) { c.dest = bytes.Repeat([]byte{0x63}, 32) }},
		{"original-to-other-receiver", func(c *call) {
			tx := *c.m.original
			tx.RcvAddr = bytes.Repeat([]byte{0x63}, 32)
			c.m.original = &tx
		}},
		{"other-token", func(c *call) { c.token = []byte("OTHER-abcdef") }},
		{"other-class", func(c *call) { c.b.identity.class = "SUPPLY" }},
		{"effect-width", func(c *call) { c.b.identity.effect = c.b.identity.effect[1:] }},
		{"commitment-width", func(c *call) { c.b.identity.commitment = c.b.identity.commitment[1:] }},
		{"roles-other-original", func(c *call) { c.b.roles.OriginalHash = s.codec.hasher.Compute("other original") }},
		{"roles-other-source-shard", func(c *call) { c.b.roles.SourceShard = 2 }},
		{"roles-claim-guarded", func(c *call) { c.b.roles.Guarded = true }},
		{"roles-claim-relayed", func(c *call) { c.b.roles.Relayed = true }},
		{"roles-other-sender", func(c *call) { c.b.roles.Sender = bytes.Repeat([]byte{0x63}, 32) }},
		{"roles-guardian-not-original", func(c *call) { c.b.roles.Guardian = bytes.Repeat([]byte{0x64}, 32) }},
		{"roles-relayer-not-original", func(c *call) { c.b.roles.Relayer = bytes.Repeat([]byte{0x65}, 32) }},
		{"roles-other-fee-payer", func(c *call) { c.b.roles.FeePayer = bytes.Repeat([]byte{0x63}, 32) }},
		{"no-receipt", func(c *call) { c.b.receipt = nil }},
		{"receipt-of-other-payer", func(c *call) { c.b.receipt.record = otherPayerReceipt }},
		{"no-member-item", func(c *call) { c.b.member = nil }},
		{"no-funding-owner", func(c *call) { c.funding = nil }},
		{"funding-not-open", func(c *call) {
			binding, err := s.funding.binding(directFTKind, s.identity.effect)
			require.NoError(t, err)
			outcomes := make([]byte, 32)
			outcomes[0] = 1
			raw, err := s.funding.encode(binding, &CarrierFundingState{Identity: s.record.priceIdentity, Price: s.price,
				Legs: 1, Phase: CarrierTerminal, Outcomes: outcomes})
			require.NoError(t, err)
			c.b.funding.record = raw
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := *s.m
			b := s.decoded(t)
			for _, item := range []*recipientSourceItem{b.item, b.member, b.funding, b.receipt} {
				item.membership = &m
			}
			c := &call{m: &m, b: b, token: s.token, dest: s.destination, source: s.source, funding: s.funding}
			tc.change(c)
			require.False(t, c.m.bindsSourceEffect(c.b, c.token, c.dest, c.source, s.codec, s.effects, c.funding))
		})
	}
}

// A relayed original's fee payer is its relayer: the pending receipt must
// name the relayer, and the sender's receipt is refused on the same input.
func TestQualClaudeCovRecipientBindsRelayedPayer(t *testing.T) {
	s := newClaudeCovRecipientSpecimen(t)
	relayer := bytes.Repeat([]byte{0x73}, 32)
	tx := *s.tx
	tx.Version = core.InitialVersionOfTransaction + 1
	tx.RelayerAddr = relayer
	tx.RelayerSignature = bytes.Repeat([]byte{0x01}, 64)
	tx.Value = big.NewInt(0)
	s.m.original = &tx
	relayerReceipt, err := encodeSourceReceipt(s.codec, SourceReceipt{OriginalHash: s.originalHash, Payer: relayer,
		RefundBeneficiary: make([]byte, len(core.SystemAccountAddress)), Outcome: SourceReceiptPending,
		Source: receiptCoordinatesOf(s.executed), Updated: receiptCoordinatesOf(s.executed)})
	require.NoError(t, err)
	relayedRoles := func(b *recipientSourceEffectBinding) {
		b.roles.Relayed, b.roles.Relayer, b.roles.FeePayer = true, relayer, relayer
	}
	b := s.decoded(t)
	relayedRoles(b)
	// The sender's pending receipt does not bind a relayed original.
	require.False(t, s.m.bindsSourceEffect(b, s.token, s.destination, s.source, s.codec, s.effects, s.funding))
	b = s.decoded(t)
	relayedRoles(b)
	b.receipt.record = relayerReceipt
	require.True(t, s.m.bindsSourceEffect(b, s.token, s.destination, s.source, s.codec, s.effects, s.funding))
	// Unrelayed role facts cannot describe the relayed original.
	b = s.decoded(t)
	b.receipt.record = relayerReceipt
	require.False(t, s.m.bindsSourceEffect(b, s.token, s.destination, s.source, s.codec, s.effects, s.funding))
}

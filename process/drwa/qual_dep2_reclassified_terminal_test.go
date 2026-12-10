package drwa

import (
	"bytes"
	"math"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/stretchr/testify/require"
)

// Detached structural specimens only: these have no authenticated
// membership, funding, source custody, published terminal or admission.
func TestDep2ReclassTerminalOriginalAssociation(t *testing.T) {
	hash := blake2b.NewBlake2b()
	marshaller := &marshal.GogoProtoMarshalizer{}
	sender := bytes.Repeat([]byte{0x41}, 32)
	recipient := bytes.Repeat([]byte{0x42}, 32)
	destination := SourceReceiptCoordinates{Shard: 1, Epoch: 1, Nonce: 2, Round: 3}
	for _, tc := range []struct {
		name                 string
		kind                 string
		originalNonce, nonce uint64
		badBeneficiary       bool
		badCoordinates       bool
		want                 bool
	}{
		{name: "settlement association", kind: directFTSettlementResult, originalNonce: 7, nonce: 8, want: true},
		{name: "settlement wrong nonce", kind: directFTSettlementResult, originalNonce: 7, nonce: 7},
		{name: "settlement nonce overflow", kind: directFTSettlementResult, originalNonce: math.MaxUint64, nonce: 0},
		{name: "refund association", kind: directFTRefundResult, originalNonce: 7, nonce: 7, want: true},
		{name: "refund wrong nonce", kind: directFTRefundResult, originalNonce: 7, nonce: 8},
		{name: "refund wrong beneficiary", kind: directFTRefundResult, originalNonce: 7, nonce: 7, badBeneficiary: true},
		{name: "wrong destination", kind: directFTSettlementResult, originalNonce: 7, nonce: 8, badCoordinates: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			original := &nativeTx.Transaction{Nonce: tc.originalNonce, SndAddr: sender, RcvAddr: recipient, Value: new(big.Int), GasPrice: 1}
			raw, err := marshaller.Marshal(original)
			require.NoError(t, err)
			originalHash := hash.Compute(string(raw))
			source := &directFTSourceRecord{
				identity:    valueEffectIdentity{class: directFTKind, effect: hash.Compute("detached structural effect")},
				roles:       nativeValidation.NativeOriginalSourceFacts{Sender: sender, FeePayer: sender, OriginalHash: originalHash},
				destination: recipient, contextHash: hash.Compute("detached structural context"),
				origin: SourceReceiptCoordinates{Shard: 0},
			}
			result := &smartContractResult.SmartContractResult{
				Nonce: tc.nonce, SndAddr: recipient, RcvAddr: sender, Value: new(big.Int), GasPrice: original.GasPrice,
				OriginalTxHash: originalHash, PrevTxHash: originalHash,
			}
			record := directFTTerminalRecord{kind: tc.kind, effect: source.identity.effect, context: source.contextHash, destination: destination}
			if tc.kind == directFTRefundResult {
				record.refundTo = sender
				if tc.badBeneficiary {
					record.refundTo = recipient
				}
			}
			executed := destination
			if tc.badCoordinates {
				executed.Round++
			}
			require.Equal(t, tc.want, boundDirectFTTerminalOriginal(record, source, original, originalHash, result, executed))
		})
	}
}

func TestDep2ReclassTerminalBindingRefusesUnownedMembership(t *testing.T) {
	// Reuse the same detached structural association for the positive
	// predicate and the binding refusal. No native owner, carrier or
	// selected continuation limits are supplied.
	hash := blake2b.NewBlake2b()
	marshaller := &marshal.GogoProtoMarshalizer{}
	sender, recipient := bytes.Repeat([]byte{0x41}, 32), bytes.Repeat([]byte{0x42}, 32)
	destination := SourceReceiptCoordinates{Shard: 1, Epoch: 1, Nonce: 2, Round: 3}
	for _, kind := range []string{directFTSettlementResult, directFTRefundResult} {
		t.Run(kind, func(t *testing.T) {
			original := &nativeTx.Transaction{Nonce: 7, SndAddr: sender, RcvAddr: recipient, Value: new(big.Int), GasPrice: 1}
			raw, err := marshaller.Marshal(original)
			require.NoError(t, err)
			originalHash := hash.Compute(string(raw))
			source := &directFTSourceRecord{
				identity:    valueEffectIdentity{class: directFTKind, effect: hash.Compute("detached structural effect")},
				roles:       nativeValidation.NativeOriginalSourceFacts{Sender: sender, FeePayer: sender, OriginalHash: originalHash},
				destination: recipient, contextHash: hash.Compute("detached structural context"),
				origin: SourceReceiptCoordinates{Shard: 0},
			}
			baseline := &smartContractResult.SmartContractResult{
				Nonce: original.Nonce + 1, SndAddr: recipient, RcvAddr: sender, Value: new(big.Int), GasPrice: original.GasPrice,
				OriginalTxHash: originalHash, PrevTxHash: originalHash, Data: []byte("ordinary baseline"),
			}
			record := directFTTerminalRecord{kind: kind, effect: source.identity.effect, context: source.contextHash, destination: destination}
			if kind == directFTRefundResult {
				baseline.Nonce = original.Nonce
				record.refundTo = sender
				record.baseline = baseline.Data
			}
			membership := &recipientNativeOriginal{original: original, originalHash: originalHash, producer: source.origin.Shard, consumer: destination.Shard}
			effect := &recipientSourceEffectBinding{item: &recipientSourceItem{membership: membership}, record: source, identity: source.identity}

			// Accepted structural control: every non-owner predicate at
			// L168-176 holds, and the same original/result association
			// is accepted independently at L134-155. Changing only the
			// terminal nonce invalidates that association.
			require.NotNil(t, effect.item.membership.original)
			require.Equal(t, destination.Shard, membership.consumer)
			require.Equal(t, source.origin.Shard, membership.producer)
			require.Equal(t, source.identity.effect, effect.identity.effect)
			require.Equal(t, source.identity.commitment, effect.identity.commitment)
			require.True(t, boundDirectFTTerminalOriginal(record, source, original, originalHash, baseline, destination))
			mismatched := *baseline
			mismatched.Nonce++
			require.False(t, boundDirectFTTerminalOriginal(record, source, original, originalHash, &mismatched, destination))
			require.Nil(t, membership.owner)

			// Actual native membership stops the binding at L174.
			// Do not manufacture its owner or the resources that would
			// be required to continue to L179-187.
			raw, err = bindDirectFTTerminalResult(nil, effect, kind, destination, baseline, directFTTerminalLimits{})
			require.ErrorIs(t, err, errValueEffectCompletion)
			require.Nil(t, raw)
			require.Equal(t, []byte("ordinary baseline"), baseline.Data)
			require.Nil(t, membership.owner)
		})
	}
}

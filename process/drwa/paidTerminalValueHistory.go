package drwa

import (
	"bytes"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-go/sharding"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

var errPaidTerminalValueHistory = errors.New("invalid DRWA paid terminal value history")

// paidTerminalOriginalIndex is a readback of the continuation owner's
// complete retained original index for one canonical position subject. The
// proof must be derived from that index, independently of the returned
// terminal list. This is a transient view, not a second storage codec.
type paidTerminalOriginalIndex struct {
	count uint64
	proof []byte
}

// paidTerminalOriginal uses the existing source, funding and receipt shapes.
// The canonical result/return and target proofs must be obtained from the
// native continuation owner, not reconstructed from a supplied result name.
type paidTerminalOriginal struct {
	source                 *directFTSourceRecord
	receipt                SourceReceipt
	funding                *CarrierFundingState
	target                 SourceReceiptCoordinates
	resultHash, returnHash []byte
	terminalProof          []byte
}

// paidTerminalValueSource is the narrow X40 join. Each method authenticates
// the current CEB and exact subject through native canonical records. The
// first reads the full original index; the second reads each original's
// canonical target/result or return and source terminal disposition. Missing
// storage, pending outcome or unavailable proof is an error, never zero.
type paidTerminalValueSource interface {
	ReadPaidTerminalOriginalIndex(reconciliationSubject) (paidTerminalOriginalIndex, error)
	ReadPaidTerminalOriginals(reconciliationSubject, paidTerminalOriginalIndex) ([]paidTerminalOriginal, error)
	IsInterfaceNil() bool
}

// paidTerminalValueHistory does no native write and owns no paid outcome.
// It checks the two independent readbacks before making the existing C9
// inventory shape available to a selected terminal consumer.
type paidTerminalValueHistory struct {
	codec       *registrationRecords
	coordinator sharding.Coordinator
	source      paidTerminalValueSource
}

func newPaidTerminalValueHistory(codec *registrationRecords, coordinator sharding.Coordinator,
	source paidTerminalValueSource) (*paidTerminalValueHistory, error) {
	if codec == nil || codec.state == nil || check.IfNil(codec.hasher) ||
		check.IfNil(coordinator) || check.IfNil(source) {
		return nil, errPaidTerminalValueHistory
	}
	return &paidTerminalValueHistory{codec: codec, coordinator: coordinator, source: source}, nil
}

func (v *paidTerminalValueHistory) ReadPaidTerminalHistory(subject reconciliationSubject) (*SetupOriginEffectInventory, error) {
	if v == nil || v.codec == nil || check.IfNil(v.source) ||
		!vmcommon.ValidateToken(subject.token) || subject.epoch == 0 ||
		len(subject.cebHash) != v.codec.hasher.Size() || len(subject.hash) != v.codec.hasher.Size() ||
		len(subject.key) == 0 || subject.locus >= v.coordinator.NumberOfShards() {
		return nil, errPaidTerminalValueHistory
	}
	index, err := v.source.ReadPaidTerminalOriginalIndex(subject)
	if err != nil || index.count == 0 || len(index.proof) != v.codec.hasher.Size() {
		return nil, errPaidTerminalValueHistory
	}
	originals, err := v.source.ReadPaidTerminalOriginals(subject, paidTerminalOriginalIndex{
		count: index.count, proof: bytes.Clone(index.proof),
	})
	if err != nil || uint64(len(originals)) != index.count {
		return nil, errPaidTerminalValueHistory
	}
	effects := make([]SetupOriginTerminalEffect, 0, len(originals))
	for i := range originals {
		original := &originals[i]
		if !v.validPaidTerminalOriginal(subject, original) ||
			(i != 0 && bytes.Compare(effects[i-1].Identity, original.source.identity.effect) >= 0) {
			return nil, errPaidTerminalValueHistory
		}
		effects = append(effects, SetupOriginTerminalEffect{
			Identity:       bytes.Clone(original.source.identity.effect),
			Targets:        []uint32{original.target.Shard},
			TerminalProofs: [][]byte{bytes.Clone(original.terminalProof)},
		})
	}
	return &SetupOriginEffectInventory{Token: bytes.Clone(subject.token), Epoch: subject.epoch,
		CEBHash: bytes.Clone(subject.cebHash), CompleteProof: bytes.Clone(index.proof), Effects: effects}, nil
}

func (v *paidTerminalValueHistory) validPaidTerminalOriginal(subject reconciliationSubject, original *paidTerminalOriginal) bool {
	r := original.source
	if r == nil || original.funding == nil || r.identity.class != directFTKind ||
		!bytes.Equal(r.identity.token, subject.token) || r.cebEpoch != subject.epoch ||
		len(r.identity.effect) != v.codec.hasher.Size() || len(r.identity.commitment) != v.codec.hasher.Size() ||
		len(r.contextHash) != v.codec.hasher.Size() || len(r.fundingBinding) != v.codec.hasher.Size() ||
		len(r.nativePayloadDigest) != v.codec.hasher.Size() ||
		len(r.roles.OriginalHash) != v.codec.hasher.Size() ||
		!bytes.Equal(r.receiptIdentity, r.roles.OriginalHash) ||
		r.roles.SourceShard != r.origin.Shard || len(r.roles.Sender) != len(core.SystemAccountAddress) ||
		len(r.destination) != len(core.SystemAccountAddress) || r.quantity == nil || r.quantity.Sign() <= 0 ||
		len(original.terminalProof) != v.codec.hasher.Size() ||
		r.origin.Shard != subject.locus || r.origin.Shard == core.MetachainShardId ||
		v.coordinator.ComputeId(r.destination) != original.target.Shard ||
		original.target.Shard == r.origin.Shard || original.target.Shard >= v.coordinator.NumberOfShards() {
		return false
	}
	receipt, funding := original.receipt, original.funding
	if !sourceReceiptValid(v.codec, receipt) || !bytes.Equal(receipt.OriginalHash, r.roles.OriginalHash) || receipt.Source != r.origin ||
		!receipt.Completed || !receipt.GasFinal || !receipt.RefundKnown ||
		receipt.ChargedGas == 0 || receipt.RefundedGas > receipt.ChargedGas ||
		!receipt.Updated.atOrAfter(receipt.Source) ||
		funding.Phase != CarrierTerminal || funding.Legs != 1 || !funding.HasOutcome(0) ||
		len(r.priceIdentity) != v.codec.hasher.Size() || !bytes.Equal(funding.Identity, r.priceIdentity) ||
		funding.Price.Source == 0 || funding.Price.Destination == 0 || funding.Price.Success == 0 ||
		funding.Price.Refund == 0 || funding.Price.Completion == 0 ||
		funding.Price.Destination != r.destinationGas || funding.Price.Success != r.successGas ||
		funding.Price.Refund != r.refundGas || funding.Price.Completion != r.completionGas {
		return false
	}
	settled := receipt.Outcome == SourceReceiptSettled && len(original.resultHash) == v.codec.hasher.Size() && len(original.returnHash) == 0
	returned := receipt.Outcome == SourceReceiptReturned && len(original.returnHash) == v.codec.hasher.Size() && len(original.resultHash) == 0
	return settled && bytes.Equal(original.terminalProof, original.resultHash) ||
		returned && bytes.Equal(original.terminalProof, original.returnHash)
}

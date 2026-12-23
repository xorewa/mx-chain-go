package drwa

import (
	"bytes"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-go/common"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// RootAckCreditCarrierClass names the direct, paying native presentation of
// one complete canonical root-ACK phase. Its Source schedule entry prices
// the complete configured shard set; there is no cross-shard leg in this
// presentation and the other four entries must be zero. No value is selected
// here. A missing active schedule entry refuses the operation.
const RootAckCreditCarrierClass = "RootAckCredit"

// RootAckCreditFunctionName is the metachain ESDT system-contract driver
// operation for the complete native credit presentation.
const RootAckCreditFunctionName = "DRWACreditRootAck"

// RootAckEvidence is the already-produced canonical result witness for one
// shard. The caller supplies no witness bytes or authority selection. Credit
// verifies all items through the installed ConvergenceHost before writing.
type RootAckEvidence struct {
	Ack, Marker []byte
	State       [][]byte
}

// RootAckEvidenceSource obtains the exact selected phase's canonical result
// witnesses at the block in execution. A source that cannot produce every
// shard leaves the phase uncredited.
type RootAckEvidenceSource interface {
	RootAckEvidence(RootSelectedRecord, RootFencePhase, uint32) (RootAckEvidence, error)
	IsInterfaceNil() bool
}

// RootPaidAckCarrier enters the existing native writer and canonical proof
// reader from a direct, sender-paid V2 driver operation. It installs no new
// authority, proof codec, ACK format or state. The selected source, witness
// source and active price must be supplied by their owning components.
type RootPaidAckCarrier struct {
	writer   *RootNativeWriter
	credit   *RootNativeAckCredit
	evidence RootAckEvidenceSource
	prices   CarrierPriceSource
}

// NewRootPaidAckCarrier accepts only the exact writer that owns the credit's
// native journal. Missing selected sources or a detached credit refuse.
func NewRootPaidAckCarrier(writer *RootNativeWriter, credit *RootNativeAckCredit,
	evidence RootAckEvidenceSource, prices CarrierPriceSource) (*RootPaidAckCarrier, error) {
	if writer == nil || credit == nil || credit.writer != writer || writer.boundary == nil ||
		check.IfNil(evidence) || check.IfNil(prices) {
		return nil, ErrRootEffectivity
	}
	selected, ok := writer.source.(*RootCanonicalAckSource)
	if !ok || selected.credits != credit {
		return nil, ErrRootEffectivity
	}
	return &RootPaidAckCarrier{writer: writer, credit: credit, evidence: evidence, prices: prices}, nil
}

func (c *RootPaidAckCarrier) IsInterfaceNil() bool { return c == nil }

// InstallRootPaidAckCarrier registers the paid native operation on the exact
// metachain store that owns its writer. There is no default route: node
// assembly must first supply the selected root, canonical evidence source and
// active schedule. The existing dispatch rejects duplicate registration.
func InstallRootPaidAckCarrier(classification *MetaClassification, carrier *RootPaidAckCarrier) error {
	if classification == nil || carrier == nil || carrier.writer == nil || carrier.writer.codec == nil ||
		len(classification.stores) == 0 || classification.stores[0] != carrier.writer.codec.state.accounts {
		return ErrInvalidRegistryRegistration
	}
	selectedTransition := func(transition []byte) (bool, error) {
		selected, err := carrier.writer.source.ReadSelectedRoot()
		return err == nil && bytes.Equal(selected.TransitionID, transition), err
	}
	return classification.SetSelectedTransitionDriverOperation(RootAckCreditFunctionName, carrier.Drive, selectedTransition)
}

// Drive is called only by the native direct-call dispatch after V2 has
// charged the original payer. The only transaction arguments identify the
// already selected transition and current phase; no shard, proof, roster or
// tariff is accepted from the caller. One active schedule quote reserves all
// configured shards before the first credit write. The native journal rolls
// back the entire phase if any canonical item is missing or mismatched.
func (c *RootPaidAckCarrier) Drive(input *vmcommon.ContractCallInput, available uint64) (*vmcommon.VMOutput, uint64, error) {
	if c == nil || c.writer == nil || c.credit == nil || input == nil || input.CallType != vmData.DirectCall ||
		input.CallValue == nil || input.CallValue.Sign() != 0 || len(input.ESDTTransfers) != 0 ||
		!bytes.Equal(input.RecipientAddr, core.ESDTSCAddress) || input.Function != RootAckCreditFunctionName || len(input.Arguments) != 2 ||
		len(input.Arguments[1]) != 1 || available > input.GasProvided {
		return nil, 0, ErrRootEffectivity
	}
	b, err := c.writer.selected()
	if err != nil || !bytes.Equal(input.Arguments[0], b.selected.TransitionID) {
		return nil, 0, keepNodeLocalFault(err, ErrRootEffectivity)
	}
	progress, err := c.writer.ReadProgress()
	phase := RootFencePhase(input.Arguments[1][0])
	if err != nil || progress.Phase != phase || phase < RootFenceDisseminating || phase > RootFenceClearConvergence {
		return nil, 0, keepNodeLocalFault(err, ErrRootEffectivity)
	}
	if _, err = c.credit.ReadCompletedPhase(b.selected, phase); err == nil {
		return nil, 0, keepNodeLocalFault(err, ErrRootEffectivity)
	}
	var price CarrierPrice
	if c.writer.gas == nil {
		price, err = c.prices.CarrierPrice(RootAckCreditCarrierClass)
	} else {
		retained, readErr := c.writer.gas.Read(b.selected)
		if readErr != nil || c.writer.gas.retry == nil ||
			len(input.RelayerAddr) != 0 || len(input.CallerAddr) != len(core.ESDTSCAddress) ||
			len(input.CurrentTxHash) != common.HashSize ||
			(len(input.OriginalCallerAddr) != 0 && !bytes.Equal(input.OriginalCallerAddr, input.CallerAddr)) ||
			(len(input.OriginalTxHash) != 0 && !bytes.Equal(input.OriginalTxHash, input.CurrentTxHash)) {
			return nil, 0, keepNodeLocalFault(readErr, errors.Join(ErrRootEffectivity, ErrCarrierFunding))
		}
		if c.writer.gas.quotes.VerifyPayingRootOriginal(rootSelectedCopy(b.selected), input.Function,
			phase, bytes.Clone(retained.PriceIdentity), bytes.Clone(input.CurrentTxHash),
			bytes.Clone(input.CallerAddr)) != nil {
			return nil, 0, errors.Join(ErrRootEffectivity, ErrCarrierFunding)
		}
		budget, budgetErr := c.writer.gas.retry.PinnedRootRetryBudget(rootSelectedCopy(b.selected),
			bytes.Clone(retained.PriceIdentity), phase)
		if budgetErr != nil || budget.AckSource == 0 {
			return nil, 0, errors.Join(ErrRootEffectivity, ErrCarrierFunding)
		}
		price.Source = budget.AckSource
		err = nil
	}
	if err != nil || price.Source == 0 || price.Destination != 0 || price.Success != 0 ||
		price.Refund != 0 || price.Completion != 0 {
		return nil, 0, errors.Join(ErrRootEffectivity, ErrCarrierFunding)
	}
	if available < price.Source {
		return nil, 0, ErrCarrierUnderfunded
	}
	err = c.writer.boundary.Execute(func() (*vmcommon.VMOutput, error) {
		if _, e := c.credit.ReadCompletedPhase(b.selected, phase); e == nil {
			return nil, keepNodeLocalFault(e, ErrRootEffectivity)
		}
		for _, shard := range b.selected.Shards {
			proof, e := c.evidence.RootAckEvidence(b.selected, phase, shard)
			if e != nil {
				return nil, e
			}
			if e := c.credit.credit(phase, shard, proof.Ack, proof.Marker, false, proof.State...); e != nil {
				return nil, e
			}
		}
		if _, e := c.credit.ReadCompletedPhase(b.selected, phase); e != nil {
			return nil, e
		}
		return nil, nil
	})
	if err != nil {
		return nil, 0, errors.Join(ErrRootEffectivity, err)
	}
	remaining := available - price.Source
	return &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, GasRemaining: remaining}, remaining, nil
}

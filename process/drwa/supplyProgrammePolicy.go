package drwa

import (
	"bytes"

	"github.com/multiversx/mx-chain-core-go/core"

	"github.com/multiversx/mx-chain-core-go/core/check"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// The authoritative programme reader resolves a complete direction matrix,
// independent of the request. No programme can redefine the native D19 class
// predicates. These coordinates do not choose a new wire representation.
type supplyProgrammeRow struct {
	factors     ordinarySupplyFactorTable
	setup, open bool
}

type supplyRedemptionUse uint8

const (
	// Explicit competent observation that affected OPEN redemption is not
	// offered/used. This never waives the existing fulfilment requirement.
	supplyNoOpenRedemption supplyRedemptionUse = iota + 1
	supplyUnrelatedOpenBurn
	supplyControlledOpenBurn
)

type supplyProgrammeObservation struct {
	// Exact current scope, class and body digest derived from authenticated
	// operation/purpose, not signature presence or the caller's class label.
	scope, digest, retirement, redemptionCycle []byte
	class                                      supplyAccountingClass
	increase, decrease                         supplyProgrammeRow
	disposal                                   ordinaryDisposalPolicy
	redemptionUse                              supplyRedemptionUse
	control                                    redemptionControlObservation
}

type supplyProgrammeReader interface {
	ReadSupplyProgramme(*HeaderTimeContext, lifecycleReadView, []byte) (supplyProgrammeObservation, error)
	IsInterfaceNil() bool
}

func (r supplyProgrammeRow) allows(lifecycle string) bool {
	return lifecycle == "SETUP" && r.setup || lifecycle == "OPEN" && r.open
}

// validateSupplyProgramme composes the selected native class/factor contract
// with the existing SP2-49 exact body/certificates. Its source is the current
// programme policy owner. It never supplies a successful native class merely
// because ordinary factors failed or a retirement GAS exists.
func validateSupplyProgramme(codec *registrationRecords, b supplyActionBody, view lifecycleReadView,
	p supplyActionPolicy, observation supplyProgrammeObservation, at HeaderMilliseconds, maxAmountBytes int) error {
	if codec == nil || len(p.digest) != codec.hasher.Size() || !bytes.Equal(observation.digest, p.digest) ||
		len(p.scope) == 0 || !bytes.Equal(observation.scope, p.scope) || observation.class != b.class ||
		!bytes.Equal(observation.retirement, b.retirement) {
		return errSupplyAccounting
	}
	if !supplyFamilyOperationSupported(core.ESDTType(b.family), b.function) {
		return errSupplyAccounting
	}
	if _, err := supplyAccountingDirection(b.class, b.function); err != nil {
		return err
	}
	// The SP2-49 predicate is fixed; the terminal class never consults
	// ordinary masks/disposal or the OPEN-only PB-02 programme path.
	if b.class == supplyTerminalDecrease {
		return checkSupplyActionPolicy(b, view, p)
	}
	if checkOrdinarySupplyFactors(supplyOrdinaryIncrease, observation.increase.factors, observation.increase.factors.required) != nil ||
		checkOrdinarySupplyFactors(supplyOrdinaryDecrease, observation.decrease.factors, observation.decrease.factors.required) != nil {
		return errSupplyAccounting
	}
	row := observation.increase
	if b.class == supplyOrdinaryDecrease {
		row = observation.decrease
		if observation.disposal != p.disposal {
			return errSupplyAccounting
		}
	}
	if !row.allows(view.lifecycle) || row.factors != p.factors {
		return errSupplyAccounting
	}
	if err := checkSupplyActionPolicy(b, view, p); err != nil {
		return err
	}
	if b.class != supplyOrdinaryDecrease || view.lifecycle != "OPEN" {
		return nil
	}
	// An OPEN redemption proof may not be replaced by an unrelated burn or
	// the terminal exception. In an admitted programme the whole-origin
	// controller must attest IDLE before an unrelated burn; while held,
	// only the exact fulfilled cycle quantity is admissible.
	subject := redemptionControlSubject{b.token, b.origin, b.cebHash, p.scope, b.epoch}
	switch observation.redemptionUse {
	case supplyNoOpenRedemption:
		if len(observation.redemptionCycle) != 0 || observation.control.phase != 0 {
			return errSupplyAccounting
		}
		return nil
	case supplyUnrelatedOpenBurn:
		if err := checkRedemptionControlSubject(codec, subject, at, observation.control); err != nil || observation.control.phase != redemptionIdle ||
			len(observation.redemptionCycle) != 0 || !observation.control.actionFresh || !bytes.Equal(observation.control.actionDigest, p.digest) {
			return keepNodeLocalFault(err, errSupplyAccounting)
		}
		return nil
	case supplyControlledOpenBurn:
		return checkOpenRedemptionControl(codec, subject, at, observation.control,
			redemptionControlRequest{action: redemptionBurn, nonce: b.nonce, quantity: b.quantity, digest: p.digest, cycle: observation.redemptionCycle}, maxAmountBytes)
	default:
		return errSupplyAccounting
	}
}

type programmeSupplyPolicyReader struct {
	base           supplyActionPolicyReader
	programme      supplyProgrammeReader
	body           supplyActionBody
	codec          *registrationRecords
	maxAmountBytes int
}

func (r *programmeSupplyPolicyReader) IsInterfaceNil() bool { return r == nil }

func (r *programmeSupplyPolicyReader) ReadSupplyAction(header *HeaderTimeContext, view lifecycleReadView, digest []byte) (supplyActionPolicy, error) {
	if r == nil || header == nil || r.codec == nil || check.IfNil(r.base) || check.IfNil(r.programme) {
		return supplyActionPolicy{}, errSupplyAccounting
	}
	p, err := r.base.ReadSupplyAction(header, cloneLifecycleReadView(view), bytes.Clone(digest))
	if err != nil {
		return supplyActionPolicy{}, err
	}
	if !bytes.Equal(p.digest, digest) {
		return supplyActionPolicy{}, errSupplyAccounting
	}
	observation, err := r.programme.ReadSupplyProgramme(header, cloneLifecycleReadView(view), bytes.Clone(digest))
	if err != nil {
		return supplyActionPolicy{}, err
	}
	at, err := header.Milliseconds()
	if err != nil {
		return supplyActionPolicy{}, err
	}
	if err = validateSupplyProgramme(r.codec, r.body, view, p, observation, at, r.maxAmountBytes); err != nil {
		return supplyActionPolicy{}, err
	}
	return p, nil
}

// Compose the actual SP2-49 owner, not a second native parser, nonce, writer
// or approval scheme. The programme observer is read inside its existing
// read-only verification and borrowed native journal. No installed caller
// or unsigned public local-burn route is created.
func (o *supplyNativeOperation) executeProgrammeSupply(operation *rollbackOperation, reader *setupLocalStateReader,
	header *HeaderTimeContext, input *vmcommon.ContractCallInput, body supplyActionBody, base supplyActionPolicyReader,
	programme supplyProgrammeReader, pa, sa supplyActionCertificate, resolve routeNativeResolver) (*vmcommon.VMOutput, error) {
	if o == nil || reader == nil || reader.current == nil || reader.records == nil || check.IfNil(base) || check.IfNil(programme) {
		return nil, errSupplyAccounting
	}
	p := &programmeSupplyPolicyReader{base: base, programme: programme, body: body, codec: reader.current.current.codec, maxAmountBytes: reader.records.maxAmountBytes}
	return o.executeVerifiedSupply(operation, reader, header, input, body, p, pa, sa, resolve)
}

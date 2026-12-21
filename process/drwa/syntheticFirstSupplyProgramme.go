package drwa

import (
	"bytes"
	"encoding/hex"
	"math/big"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// The independently current evidence supplier owns authentication and effectivity
// of the exact programme, action, receipt locus and clearance. This is a private
// component interface, not a certificate format or an appointment. There is
// no installed competent supplier; synthetic fixtures cannot establish one.
type syntheticFirstSupplyProgrammeEvidenceReader interface {
	ReadCurrentFirstSupplyProgrammeEvidence(*HeaderTimeContext, lifecycleReadView, []byte, []byte) (syntheticFirstSupplyProgrammeEvidence, error)
	IsInterfaceNil() bool
}

type syntheticFirstSupplyProgrammeEvidence struct {
	programme                     string
	version                       uint64
	scope, headerHash, supplyHash []byte
	body                          supplyActionBody
	input                         *vmcommon.ContractCallInput
	facts                         syntheticSupplyDirectionFacts
}

// A successful candidate assessment means only that the selected synthetic
// construction binds the given evidence and native coordinates. It is
// deliberately not a supplyProgrammeObservation and cannot authorize supply.
type syntheticFirstSupplyProgrammeAssessment struct {
	programme     string
	version       uint64
	scope, digest []byte
	factors       ordinarySupplyFactorTable
}

type syntheticFirstSupplyProgrammeOwner struct {
	current  *currentLocalDependencies
	records  *rootLeafRecords
	evidence syntheticFirstSupplyProgrammeEvidenceReader
}

func (o *syntheticFirstSupplyProgrammeOwner) IsInterfaceNil() bool { return o == nil }

var _ supplyProgrammePolicyOwner = (*syntheticFirstSupplyProgrammeOwner)(nil)

// Entry 244 O2/O3 remain operationally held, including after an exact
// synthetic component assessment. Do not publish an authorization observation
// before supported native interpretation and actual competent evidence are
// independently established. The owner is not attached to the ingress.
func (o *syntheticFirstSupplyProgrammeOwner) VerifySupplyProgramme(header *HeaderTimeContext, view lifecycleReadView, digest, raw []byte) (supplyProgrammeObservation, error) {
	if _, err := o.assess(header, view, digest, raw); err != nil {
		return supplyProgrammeObservation{}, err
	}
	return supplyProgrammeObservation{}, errSupplyAccounting
}

func (o *syntheticFirstSupplyProgrammeOwner) assess(header *HeaderTimeContext, view lifecycleReadView, digest, raw []byte) (syntheticFirstSupplyProgrammeAssessment, error) {
	var none syntheticFirstSupplyProgrammeAssessment
	if o == nil || o.current == nil || o.current.codec == nil || o.records == nil ||
		o.records.codec != o.current.codec || check.IfNil(o.evidence) ||
		len(digest) != o.current.codec.hasher.Size() || view.activation != "Active" ||
		view.lifecycle != "SETUP" || view.cebEpoch != registrationGenesisEpoch || view.tokenType != uint32(core.Fungible) {
		return none, errSupplyAccounting
	}
	at, err := governedTimeAt(header, view.supplyOriginShard)
	if err != nil {
		return none, err
	}
	identity, _ := header.HeaderIdentity()
	supply, err := boundSupplyRecord(o.records, view, raw)
	if err != nil || supply.accounting.nextSupplyNonce != 0 || supply.accounting.cumulativeIssued.Sign() != 0 || supply.accounting.liveSupply.Sign() != 0 {
		return none, keepNodeLocalFault(err, errSupplyAccounting)
	}
	hash := o.current.codec.hasher.Compute(string(raw))
	e, err := o.evidence.ReadCurrentFirstSupplyProgrammeEvidence(header, cloneLifecycleReadView(view), bytes.Clone(digest), bytes.Clone(hash))
	if err != nil {
		return none, err
	}
	b := e.body
	if !bytes.Equal(e.headerHash, identity) || !bytes.Equal(e.supplyHash, hash) || len(e.scope) == 0 ||
		b.class != supplyOrdinaryIncrease || b.function != core.BuiltInFunctionESDTLocalMint ||
		b.family != view.tokenType || b.epoch != view.cebEpoch || b.actionNonce != 0 || b.nonce != 0 ||
		!bytes.Equal(b.token, view.token) || !bytes.Equal(b.cebHash, view.cebHash) || !bytes.Equal(b.origin, view.supplyOrigin) ||
		at < b.validFrom || at > b.validUntil {
		return none, errSupplyAccounting
	}
	exact, err := exactSupplyBody(o.current.codec, b, e.input, o.records.maxAmountBytes)
	if err != nil || !bytes.Equal(exact, digest) || len(e.input.Arguments) != 2 ||
		len(e.input.Arguments[1]) > o.records.maxAmountBytes || new(big.Int).SetBytes(e.input.Arguments[1]).Cmp(b.quantity) != 0 {
		return none, keepNodeLocalFault(err, errSupplyAccounting)
	}
	if _, err = readCurrentSyntheticSupplyProfileAtView(o.current, view.token, view.cebEpoch, view.cebHash, e.programme, e.version, &view); err != nil {
		return none, err
	}
	// Current native agreement alone cannot override the selected synthetic
	// catalogue. In particular the fixed O199 P2 origin is exact public
	// fixture identity, not an inferred or newly appointed account.
	design, err := syntheticTerminalDesignFor(e.programme)
	if err != nil || string(view.closurePlan) != design.closure ||
		(design.fixedOrigin != "" && hex.EncodeToString(view.supplyOrigin) != design.fixedOrigin) {
		return none, keepNodeLocalFault(err, errSupplyAccounting)
	}
	// The first P09 locus is independently evidenced, not inferred from
	// accounting zeros alone. At this first-FT-only component, Programme 2
	// must use that exact selected locus; other programmes must not.
	if e.facts.firstP09 != (e.programme == "synthetic-sp2-03-programme-2") {
		return none, errSupplyAccounting
	}
	if err = assessSyntheticSupplyDirection(e.programme, b.class, core.ESDTType(b.family), b.function, view.lifecycle, e.facts); err != nil {
		return none, err
	}
	if _, err = governedTimeAt(header, view.supplyOriginShard); err != nil {
		return none, err
	}
	required := supplyFactorB3 | supplyFactorC1 | supplyFactorC4 | supplyFactorD1 | supplyFactorE1
	return syntheticFirstSupplyProgrammeAssessment{e.programme, e.version, bytes.Clone(e.scope), bytes.Clone(exact),
		ordinarySupplyFactorTable{required, supplyAllFactors &^ required}}, nil
}

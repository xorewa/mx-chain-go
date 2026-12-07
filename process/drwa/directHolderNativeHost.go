package drwa

import (
	"bytes"

	"github.com/multiversx/mx-chain-core-go/core/check"
	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// Inputs are supplied only by the pinned synthetic lifecycle configuration.
// Neither field is a fallback to structural V1 record width or native FT gas.
type directHolderRouteProfile struct {
	positiveAmountBytes, gateGas uint64
}

// The independently owned current profile and holder producers must prove
// these exact observations. This adapter does not decode a new CEB schema or
// regard DB presence, a caller-supplied decision, or a boolean as authority.
type directHolderCurrentPolicy interface {
	VerifyDirectHolderProfile(*HeaderTimeContext, positionTransferBinding, directHolderRouteProfile) error
	CurrentDirectHolderFactors(*HeaderTimeContext, positionTransferBinding, []byte, []byte, directHolderHeads, directHolderHeads) (directHolderFactorObservation, error)
	VerifyDirectHolderRestrictions(*HeaderTimeContext, positionTransferBinding, []byte, []byte) error
	IsInterfaceNil() bool
}

type directHolderFactorObservation struct {
	source, destination                       holderFactorIdentity
	sourceMustRemainEligible                  *bool
	sourceEligibility, destinationEligibility *holderEligibilityFact
	sourceCrime, destinationCrime             *holderFinancialCrimeFact
}

// nativeDirectHolderHost joins the actual native prelude and current-policy
// producers. There is no public installer, second fee owner or acceptance
// default. It remains unusable when either measured profile input is unset.
type nativeDirectHolderHost struct {
	prelude *nativeDirectHolderPrelude
	profile directHolderRouteProfile
	policy  directHolderCurrentPolicy
}

var _ directHolderRouteHost = (*nativeDirectHolderHost)(nil)

func (h *nativeDirectHolderHost) IsInterfaceNil() bool { return h == nil }

func (h *nativeDirectHolderHost) NativePrelude(tx *nativeTx.Transaction, input *vmcommon.ContractCallInput, header *HeaderTimeContext) error {
	if h == nil || h.prelude == nil {
		return errDirectHolderRoute
	}
	if err := h.checkAmount(input); err != nil {
		return err
	}
	return h.prelude.NativePrelude(tx, input, header)
}

// checkAmount is used by the original native transaction owner after its
// own payment and nonce checks, as well as the component prelude.
func (h *nativeDirectHolderHost) checkAmount(input *vmcommon.ContractCallInput) error {
	if h == nil || h.profile.positiveAmountBytes == 0 || h.profile.gateGas == 0 ||
		check.IfNil(h.policy) || input == nil || len(input.Arguments) != 2 {
		return errDirectHolderRoute
	}
	// Magnitude width is the existing positive integer record contract, not
	// decimals, a supply grant or a right to issue. Native parse and exact
	// signed-data binding still run; zero and above-bound inputs refuse.
	width := uint64(len(bytes.TrimLeft(input.Arguments[1], "\x00")))
	if width == 0 || width > h.profile.positiveAmountBytes {
		return errDirectHolderRoute
	}
	return nil
}

func (h *nativeDirectHolderHost) GateGas(binding positionTransferBinding, header *HeaderTimeContext) (uint64, error) {
	if h == nil || header == nil || h.profile.positiveAmountBytes == 0 || h.profile.gateGas == 0 || check.IfNil(h.policy) {
		return 0, errDirectHolderRoute
	}
	if err := h.policy.VerifyDirectHolderProfile(header, cloneDirectBinding(binding), h.profile); err != nil {
		return 0, err
	}
	return h.profile.gateGas, nil
}

func (h *nativeDirectHolderHost) VerifyForward(binding positionTransferBinding, source, destination []byte,
	sourceHeads, destinationHeads directHolderHeads, header *HeaderTimeContext) error {
	if h == nil || header == nil || check.IfNil(h.policy) || len(sourceHeads.eligibility) == 0 || len(sourceHeads.financialCrime) == 0 ||
		len(destinationHeads.eligibility) == 0 || len(destinationHeads.financialCrime) == 0 {
		return errDirectHolderRoute
	}
	// A/B/D4/E1 and current capability, account, Normal plane and fence
	// restrictions are independently mandatory; the C/D pair is not a
	// substitute for them. Never ask source or destination to supply proof.
	if err := h.policy.VerifyDirectHolderRestrictions(header, cloneDirectBinding(binding), bytes.Clone(source), bytes.Clone(destination)); err != nil {
		return err
	}
	obs, err := h.policy.CurrentDirectHolderFactors(header, cloneDirectBinding(binding), bytes.Clone(source), bytes.Clone(destination),
		directHolderHeads{bytes.Clone(sourceHeads.eligibility), bytes.Clone(sourceHeads.financialCrime)},
		directHolderHeads{bytes.Clone(destinationHeads.eligibility), bytes.Clone(destinationHeads.financialCrime)})
	if err != nil {
		return err
	}
	if !bytes.Equal(obs.source.token, binding.token) || !bytes.Equal(obs.destination.token, binding.token) ||
		obs.source.cebEpoch != binding.epoch || obs.destination.cebEpoch != binding.epoch ||
		!bytes.Equal(obs.source.holder, source) || !bytes.Equal(obs.destination.holder, destination) {
		return errDirectHolderRoute
	}
	at, err := header.Milliseconds()
	if err != nil {
		return err
	}
	return checkGatedDirectHolderPair(obs.source, obs.destination, uint64(at), obs.sourceMustRemainEligible,
		obs.sourceEligibility, obs.destinationEligibility, obs.sourceCrime, obs.destinationCrime)
}

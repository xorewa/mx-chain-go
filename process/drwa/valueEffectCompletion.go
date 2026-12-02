package drwa

import (
	"bytes"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

var errValueEffectCompletion = errors.New("invalid DRWA value effect completion")

// valueEffectIdentity is supplied by the native value owner, never a public
// endpoint. Commitment binds the complete source OpenEffect, including context,
// original holder, destination and ordered value vector. The selected native
// carrier codec and its authentication remain the responsibility of that owner.
type valueEffectIdentity struct {
	class                     string
	token, effect, commitment []byte
}

// valueCompletionHost is the actual source-holder native owner. Verify must
// authenticate the exact canonical destination execution/result and the sole
// receipt or full original refund payload, including on completed delivery.
// It returns an error for absent/early/conflicting provenance. Open reads the
// matching typed OpenEffect (false only for verified absence, not a read error).
// Apply must perform the native completion (actual full refund credit when
// applicable), remove the typed OpenEffect/TAES, advance ATES and append the
// appropriate ACK, all in the borrowed native journal. A successful VM output
// is necessary, not itself evidence of value custody or canonical persistence.
// No implementation or default route is installed by this component.
type valueCompletionHost interface {
	Verify(identity valueEffectIdentity, evidence []byte) error
	Open(identity valueEffectIdentity) (bool, error)
	Apply(identity valueEffectIdentity, evidence []byte, completionGas uint64) (*vmcommon.VMOutput, error)
	IsInterfaceNil() bool
}

// valueEffectCompletion combines the existing retained funding and accumulator
// with native completion in a single exclusive rollback operation. It owns no
// additional escrow, retry authority, journal or persistent record.
type valueEffectCompletion struct {
	accounts state.AccountsAdapter
	boundary *RollbackContainment
	funding  *CarrierFunding
	effects  *OpenEffects
	host     valueCompletionHost
}

func newValueEffectCompletion(boundary *RollbackContainment, funding *CarrierFunding, effects *OpenEffects, host valueCompletionHost) (*valueEffectCompletion, error) {
	if boundary == nil || funding == nil || funding.codec == nil || effects == nil || effects.codec == nil || check.IfNil(host) ||
		funding.codec.state.accounts != effects.codec.state.accounts {
		return nil, errValueEffectCompletion
	}
	accounts := funding.codec.state.accounts
	for _, store := range boundary.stores {
		if store == accounts {
			return &valueEffectCompletion{accounts, boundary, funding, effects, host}, nil
		}
	}
	return nil, errValueEffectCompletion
}

func (v *valueEffectCompletion) complete(operation *rollbackOperation, identity valueEffectIdentity, evidence []byte, provided uint64) (*vmcommon.VMOutput, error) {
	var output *vmcommon.VMOutput
	err := operation.withWrite(v.boundary, v.accounts, func() error {
		if len(identity.class) == 0 || identity.class == AdminEffectCarrierClass ||
			len(identity.effect) != v.funding.codec.hasher.Size() ||
			len(identity.commitment) != v.funding.codec.hasher.Size() ||
			len(evidence) == 0 || len(evidence) > v.funding.codec.maxBytes {
			return errValueEffectCompletion
		}
		if _, err := v.effects.key(identity.token); err != nil {
			return err
		}
		copyIdentity := func() valueEffectIdentity {
			return valueEffectIdentity{identity.class, bytes.Clone(identity.token), bytes.Clone(identity.effect), bytes.Clone(identity.commitment)}
		}
		evidence = bytes.Clone(evidence)
		// Verify even after terminalization. A funding bitmap alone cannot
		// authenticate an arriving result or distinguish conflicting evidence.
		if err := v.host.Verify(copyIdentity(), bytes.Clone(evidence)); err != nil {
			return err
		}
		funding, err := v.funding.Read(identity.class, identity.effect)
		if err != nil {
			return err
		}
		if funding == nil || funding.Legs != 1 {
			return errValueEffectCompletion
		}
		open, err := v.host.Open(copyIdentity())
		if err != nil {
			return err
		}
		// The typed OpenEffect and its accumulator member must agree.
		account, _, set, err := v.effects.load(identity.token)
		if err != nil {
			return err
		}
		key, _, err := v.effects.member(identity.token, identity.effect, identity.commitment)
		if err != nil {
			return err
		}
		held, _, err := account.RetrieveValue(key)
		if err != nil {
			return err
		}
		if funding.Phase == CarrierTerminal && !open && len(held) == 0 {
			return nil
		}
		if !open || funding.Phase != CarrierOpen || set.count == 0 || !bytes.Equal(held, identity.commitment) {
			return errValueEffectCompletion
		}
		if provided < funding.Price.Completion {
			return ErrCarrierUnderfunded
		}
		output, err = v.host.Apply(copyIdentity(), bytes.Clone(evidence), funding.Price.Completion)
		if err != nil {
			return err
		}
		if output == nil || output.ReturnCode != vmcommon.Ok {
			return errValueEffectCompletion
		}
		open, err = v.host.Open(copyIdentity())
		if err != nil {
			return err
		}
		if open {
			return errValueEffectCompletion
		}
		result, err := v.funding.Outcome(identity.class, identity.effect, 0, provided)
		if err != nil {
			return err
		}
		if !result.Applied || !result.Terminal {
			return errValueEffectCompletion
		}
		return v.effects.Remove(identity.token, identity.effect, identity.commitment)
	})
	if err != nil {
		return nil, err
	}
	return output, nil
}

// valueDestinationGas checks the WHOLE retained partition before destination
// work, not merely the local execution limit. The price must already be bound
// to the authenticated incoming effect by the native owner. Unused outcome and
// completion resources remain in the actual native carrier, never in this helper.
func valueDestinationGas(price CarrierPrice, provided, used uint64) (uint64, error) {
	reserved, err := carrierLegGas(price)
	if err != nil {
		return 0, err
	}
	if provided < reserved {
		return 0, ErrCarrierUnderfunded
	}
	return CarrierDestinationGas(provided, price.Destination, used)
}

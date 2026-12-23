package drwa

import (
	"bytes"
	"errors"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// Q8b option A (partial control inventory): control carriers are not new value/admin effects. The
// exact funding records and canonical phase evidence must BOTH establish
// termination before the next setup transition. A callback is not an ACK.
var errSetupControlCompletion = errors.New("DRWA setup control carrier not complete")

// SetupControlCompletion is the current metachain reader for the fixed
// registration, bootstrap, activation and setup control carrier inventory.
// It neither writes an effect nor changes its funding or acknowledgement.
type SetupControlCompletion struct {
	registration    *RegistrationEffectsOwner
	bootstrap       *BootstrapReadinessOrigin
	activation      *ActivationStateOrigin
	setup           *SetupOrigin
	nativeBootstrap bool
}

func NewSetupControlCompletion(registration *RegistrationEffectsOwner, bootstrap *BootstrapStateOrigin,
	activation *ActivationStateOrigin, setup *SetupOrigin) (*SetupControlCompletion, error) {
	if registration == nil || bootstrap == nil || activation == nil || setup == nil ||
		bootstrap.args.Phase == nil || bootstrap.args.Members != registration || activation.phase != bootstrap.args.Phase || activation.funding != setup.args.Funding ||
		bootstrap.args.Funding != setup.args.Funding ||
		registration.args.Funding != setup.args.Funding ||
		registration.codec.state.accounts != setup.codec.state.accounts ||
		bootstrap.args.Phase.codec.state.accounts != setup.codec.state.accounts ||
		bootstrap.args.Phase.args.Shards != setup.args.Seal.args.Shards ||
		registration.args.Shards != bootstrap.args.Phase.args.Shards {
		return nil, errSetupControlCompletion
	}
	return &SetupControlCompletion{registration: registration, bootstrap: bootstrap.args.Phase, activation: activation, setup: setup}, nil
}

// NewNativeSetupControlCompletion binds classified setup to the exact native
// bootstrap family owner that completed activation. Funding completion alone
// cannot authenticate the activation record's durable readiness parent.
func NewNativeSetupControlCompletion(registration *RegistrationEffectsOwner, bootstrap *BootstrapStateOrigin,
	activation *ActivationStateOrigin, setup *SetupOrigin) (*SetupControlCompletion, error) {
	control, err := NewSetupControlCompletion(registration, bootstrap, activation, setup)
	if err != nil {
		return nil, err
	}
	if setup.args.Host.args.Owners[ConvergenceFamilyBootstrap] != control.bootstrap {
		return nil, errSetupControlCompletion
	}
	control.nativeBootstrap = true
	return control, nil
}

// completedActivationBootstrap verifies the actual completed phase and its
// native durable parent, then binds both to the Active record written by the
// activation completion itself. No callback or caller-selected hash suffices.
func completedActivationBootstrap(r *convergenceRecords, t convergenceTransition) ([]byte, error) {
	commitment, err := r.applicationProof(t, true)
	if err != nil {
		return nil, err
	}
	account, err := r.codec.state.systemAccount()
	if err != nil {
		return nil, err
	}
	raw, _, err := account.RetrieveValue(append([]byte(registrationActivationPrefix), t.token...))
	if err != nil {
		return nil, err
	}
	fields, err := r.codec.decodeActivationParent(raw, t.token)
	if err != nil {
		return nil, activationParentFault(err, errSetupControlCompletion)
	}
	if len(fields) != 4 || string(fields[2]) != "Active" ||
		!bytes.Equal(fields[1], t.action) || !bytes.Equal(fields[3], commitment) {
		return nil, errSetupControlCompletion
	}
	return commitment, nil
}

func (c *SetupControlCompletion) bootstrapApplicationProof(t convergenceTransition) ([]byte, error) {
	if !c.nativeBootstrap {
		return c.setup.setupApplicationProof(t, true)
	}
	if c.setup.args.Host.args.Owners[ConvergenceFamilyBootstrap] != c.bootstrap {
		return nil, errSetupControlCompletion
	}
	r := &convergenceRecords{codec: c.bootstrap.codec, boundary: c.setup.boundary, maxShards: int(c.bootstrap.args.Shards), host: c.setup.args.Host}
	return completedActivationBootstrap(r, t)
}

// completeControlFunding requires one exact effect identity and every
// configured target's successful callback. CarrierFunding.Read decodes the
// canonical bitmap and refuses an inconsistent terminal status or any bit
// outside the target set. The consuming transition still
// verifies the independent canonical evidence and every value/admin effect.
func completeControlFunding(funding *CarrierFunding, class string, effect []byte, shards uint32) error {
	state, err := funding.Read(class, effect)
	if err != nil || state == nil || state.Phase != CarrierTerminal || state.Legs != shards {
		return keepNodeLocalFault(err, errSetupControlCompletion)
	}
	return nil
}

func (c *SetupControlCompletion) verify(token []byte, epoch uint64, cebHash []byte, next string, phases []convergenceTransition) error {
	if c == nil || !vmcommon.ValidateToken(token) || epoch != 1 || len(cebHash) != c.setup.codec.hasher.Size() {
		return errSetupControlCompletion
	}
	// Registration retains the ordinal; no caller can select another
	// funding record. Bootstrap derives the original immutable phase.
	acknowledged, err := c.registration.MemberAcknowledged(token)
	if err != nil || !acknowledged {
		return keepNodeLocalFault(err, errSetupControlCompletion)
	}
	shards := c.setup.args.Seal.args.Shards
	funding := c.setup.args.Funding
	t, err := c.bootstrap.transition(token)
	if err != nil {
		return err
	}
	// OPEN checks this same parent in its mandatory full control inventory.
	// At the seal, check it here before any write.
	if c.nativeBootstrap && next == "SETUP_SEALED" {
		if _, err = c.bootstrapApplicationProof(t); err != nil {
			return err
		}
	}
	bootstrapEffect, err := controlPhaseEffect(c.bootstrap.codec, t, shards, bootstrapStateEffectTag)
	if err != nil {
		return err
	}
	if err = completeControlFunding(funding, BootstrapStateCarrierClass, bootstrapEffect, shards); err != nil {
		return err
	}
	effect, err := c.activation.activationEffect(token, cebHash)
	if err != nil {
		return err
	}
	if err = completeControlFunding(funding, ActivationStateCarrierClass, effect, shards); err != nil {
		return err
	}
	wanted := c.setup.transitionPhases(next)
	_, known := setupTransitionPhases[next]
	if !known || len(phases) != len(wanted) {
		return errSetupControlCompletion
	}
	for i, phase := range phases {
		if phase.context == nil || string(phase.context.phase) != wanted[i] ||
			phase.version != epoch || !bytes.Equal(phase.token, token) || !bytes.Equal(phase.digest, cebHash) {
			return errSetupControlCompletion
		}
		class := SetupPhaseCarrierClass
		var effect []byte
		if wanted[i] == "SETUP_SEALED" {
			class = LifecycleSealCarrierClass
			effect, err = lifecycleSealEffect(c.setup.codec, token, epoch, wanted[i])
		} else {
			effect, err = controlPhaseEffect(c.setup.codec, phase, shards, setupPhaseEffectTag)
		}
		if err != nil {
			return err
		}
		if err = completeControlFunding(funding, class, effect, shards); err != nil {
			return err
		}
	}
	return nil
}

// controlPhaseEffect derives the retained carrier's exact identity from the
// canonical transition, never a caller-selected effect hash.
func controlPhaseEffect(codec *registrationRecords, t convergenceTransition, shards uint32, tag string) ([]byte, error) {
	_, binding, err := (&convergenceRecords{codec: codec, maxShards: int(shards)}).encode(t)
	if err != nil {
		return nil, err
	}
	return controlBindingEffect(codec, binding, tag)
}

func controlBindingEffect(codec *registrationRecords, binding []byte, tag string) ([]byte, error) {
	preimage, err := codec.frame([]byte(tag), binding)
	if err != nil {
		return nil, err
	}
	return codec.hasher.Compute(string(preimage)), nil
}

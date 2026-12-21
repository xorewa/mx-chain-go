package drwa

import (
	"bytes"

	"github.com/multiversx/mx-chain-core-go/core/check"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// SetupControlEffectEvidence identifies a completed fixed setup-control
// obligation. Its canonical phase proves application on every configured
// target. The funding owner independently proves the same carrier terminal.
// Values are derived from native owners, never supplied by the OPEN caller.
type SetupControlEffectEvidence struct {
	Origin, Class                 string
	Effect, ApplicationCommitment []byte
	Targets                       []uint32
}

// setupApplicationProof reads the exact phase the native presenter has
// credited. A callback cannot create this proof. For an already-consumed
// phase, also verify its durable COMPLETE parent receipt.
func (o *SetupOrigin) setupApplicationProof(t convergenceTransition, consumed bool) ([]byte, error) {
	r := &convergenceRecords{codec: o.codec, boundary: o.boundary, maxShards: len(t.shards), host: o.args.Host}
	return r.applicationProof(t, consumed)
}

func (r *convergenceRecords) applicationProof(t convergenceTransition, consumed bool) ([]byte, error) {
	key, binding, err := r.encode(t)
	if err != nil {
		return nil, err
	}
	p, err := r.load(key, binding, len(t.shards))
	if err != nil || !p.full() || (consumed && p.status != "COMPLETE") {
		return nil, keepNodeLocalFault(err, errSetupControlCompletion)
	}
	if p.status == "COMPLETE" {
		if err = r.verifyParent(key, binding, len(t.shards), p); err != nil {
			return nil, err
		}
	}
	return bytes.Clone(p.commitment), nil
}

// VerifyOpenControlCompletion proves the post-initiation OPEN replication
// completed independently on every execution shard. The architecture's
// metachain OPEN transition precedes the asynchronous propagation; this
// read-only check does not grant a permission, rewind LRC or open an effect.
func (o *SetupOrigin) VerifyOpenControlCompletion(token []byte, epoch uint64, hash []byte) error {
	if o == nil || !o.openEvidenceRequired || !vmcommon.ValidateToken(token) {
		return errSetupControlCompletion
	}
	t, err := o.transition(token, "OPEN")
	if err != nil || t.version != epoch || !bytes.Equal(t.digest, hash) {
		return keepNodeLocalFault(err, errSetupControlCompletion)
	}
	if _, err = o.setupApplicationProof(t, false); err != nil {
		return err
	}
	effect, err := lifecycleSealEffect(o.codec, token, epoch, "OPEN")
	if err != nil {
		return err
	}
	if err = completeControlFunding(o.args.Funding, LifecycleSealCarrierClass, effect, o.args.Seal.args.Shards); err != nil {
		return err
	}
	// The native construction installs the same gate on restart. A status
	// observation does not grant permission and may refuse if a later
	// obligation is unknown; it cannot substitute arrival for evidence.
	if o.openInventory == nil {
		return errSetupControlCompletion
	}
	return o.openInventory.verifyPreOpenInventory(token, epoch, hash)
}

// PreOpenControlInventory derives the fixed, mandatory pre-OPEN control
// inventory. Registry application is bound by TYPE_PROFILE_READINESS's
// independently credited membership; activation application by setup
// readiness's current epoch-one CEB and dependency/initialization receipt.
// These observations do not replace the separate value/admin effect owners.
func (c *SetupControlCompletion) PreOpenControlInventory(token []byte, epoch uint64, hash []byte) ([]SetupControlEffectEvidence, error) {
	if c == nil || !vmcommon.ValidateToken(token) || epoch != 1 || len(hash) != c.setup.codec.hasher.Size() {
		return nil, errSetupControlCompletion
	}
	o := c.setup
	shards := o.args.Seal.args.Shards
	funding := o.args.Funding
	bootstrap, err := c.bootstrap.transition(token)
	if err != nil {
		return nil, err
	}
	bootstrapProof, err := c.bootstrapApplicationProof(bootstrap)
	if err != nil {
		return nil, err
	}
	ready, err := o.transitionToCome(token, epoch, hash, setupReadinessPhase)
	if err != nil {
		return nil, err
	}
	readyProof, err := o.setupApplicationProof(ready, true)
	if err != nil {
		return nil, err
	}
	ordinal, _, err := c.registration.Withheld(token)
	if err != nil {
		return nil, err
	}
	bootstrapEffect, err := controlPhaseEffect(c.bootstrap.codec, bootstrap, shards, bootstrapStateEffectTag)
	if err != nil {
		return nil, err
	}
	activationEffect, err := c.activation.activationEffect(token, hash)
	if err != nil {
		return nil, err
	}
	readyEffect, err := controlPhaseEffect(o.codec, ready, shards, setupPhaseEffectTag)
	if err != nil {
		return nil, err
	}
	targets := append([]uint32(nil), ready.shards...)
	out := []SetupControlEffectEvidence{
		{"RegistrationEffectsOwner", RegistryDeltaCarrierClass, registryDeltaEffect(token, ordinal), bootstrapProof, targets},
		{"BootstrapStateOrigin", BootstrapStateCarrierClass, bootstrapEffect, bootstrapProof, targets},
		{"ActivationStateOrigin", ActivationStateCarrierClass, activationEffect, readyProof, targets},
		{"SetupOrigin", SetupPhaseCarrierClass, readyEffect, readyProof, targets},
	}
	phases := []string{SetupPreSealAdminPhase, "SETUP_SEALED", setupQuiescencePhase}
	for i, phase := range phases {
		t, e := o.transitionToCome(token, epoch, hash, phase)
		if e != nil {
			return nil, e
		}
		proof, e := o.setupApplicationProof(t, i == 0)
		if e != nil {
			return nil, e
		}
		var effect []byte
		class, owner := SetupPhaseCarrierClass, "SetupOrigin"
		if phase == "SETUP_SEALED" {
			class, owner = LifecycleSealCarrierClass, "LifecycleSealOrigin"
			effect, e = lifecycleSealEffect(o.codec, token, epoch, phase)
		} else {
			effect, e = controlPhaseEffect(o.codec, t, shards, setupPhaseEffectTag)
		}
		if e != nil {
			return nil, e
		}
		out = append(out, SetupControlEffectEvidence{owner, class, effect, proof, targets})
	}
	for i := range out {
		if err = completeControlFunding(funding, out[i].Class, out[i].Effect, shards); err != nil {
			return nil, err
		}
		out[i].Targets = append([]uint32(nil), targets...)
		out[i].ApplicationCommitment = bytes.Clone(out[i].ApplicationCommitment)
	}
	return out, nil
}

// SetupOriginTerminalEffect is an origin owner's authenticated historical
// terminal observation. Each target has its own canonical terminal proof.
// The origin owner must derive the list from its native bounded effect index,
// including entries closed before the setup fence.
type SetupOriginTerminalEffect struct {
	Identity       []byte
	Targets        []uint32
	TerminalProofs [][]byte
}

// SetupOriginEffectInventory is read from the exact current origin owner.
// CompleteProof binds the owner's complete (possibly explicit empty) list to
// the token/epoch/CEB and complete target universe. Nil Effects is unknown.
type SetupOriginEffectInventory struct {
	Token, CEBHash, CompleteProof []byte
	Epoch                         uint64
	Effects                       []SetupOriginTerminalEffect
}

// SetupPreOpenEffectInventoryReader is the missing native integration seam
// for SP2-32/38 administrative, SP2-45/46 value and SP2-54 emergency origins.
// An implementation must authenticate completeness and individual terminal
// provenance from its own current canonical records; a callback, supplied
// list, detached fixture or empty accumulator alone is not that evidence.
type SetupPreOpenEffectInventoryReader interface {
	ReadPreOpenEffectInventory(token []byte, epoch uint64, hash []byte) (*SetupOriginEffectInventory, error)
	IsInterfaceNil() bool
}

// SetupPreOpenEffectOwners is fixed by native construction, not transaction
// arguments. Distinct fields prevent an omitted origin becoming an empty list.
type SetupPreOpenEffectOwners struct {
	Administrative, Value, Emergency SetupPreOpenEffectInventoryReader
}

// RequirePreOpenInventory holds native OPEN on the complete Q8b inventory.
// It does not supply any origin owner. Installation is independent of the
// synthetic profile values and cannot be inferred from a configured flag.
func (s *SetupOperations) RequirePreOpenInventory() {
	s.preOpenInventoryRequired = true
	s.args.Origin.openInventory = s
}

func (s *SetupOperations) SetPreOpenEffectOwners(owners SetupPreOpenEffectOwners) error {
	if s == nil || !s.preOpenInventoryRequired || s.preOpenOwners != nil ||
		check.IfNil(owners.Administrative) || check.IfNil(owners.Value) || check.IfNil(owners.Emergency) ||
		(s.args.NativeAdminHistory != nil && owners.Administrative != s.args.NativeAdminHistory) ||
		(s.nativeOpenOwnersRequired && (s.nativeEmergencyHistory == nil || owners.Emergency != s.nativeEmergencyHistory)) {
		return errSetupControlCompletion
	}
	s.preOpenOwners = &owners
	return nil
}

// BindNativePreOpenValueInventory lets the native value origin complete the
// existing atomic inventory binding. The other two identities are the actual
// administrative origin and the original registered emergency class; missing
// any one of the three still leaves the complete inventory uninstalled.
func (s *SetupOperations) BindNativePreOpenValueInventory(value SetupPreOpenEffectInventoryReader) error {
	if s == nil || !s.nativeOpenOwnersRequired || s.nativeEmergencyHistory == nil || s.args.NativeAdminHistory == nil {
		return errSetupControlCompletion
	}
	return s.SetPreOpenEffectOwners(SetupPreOpenEffectOwners{
		Administrative: s.args.NativeAdminHistory, Value: value, Emergency: s.nativeEmergencyHistory,
	})
}

func (s *SetupOperations) verifyPreOpenInventory(token []byte, epoch uint64, hash []byte) error {
	if s.control == nil || s.preOpenOwners == nil {
		return errSetupControlCompletion
	}
	if s.args.Origin.preSealRequired {
		if err := s.args.Origin.verifyPreSealFence(token, epoch, hash); err != nil {
			return err
		}
	}
	if _, err := s.control.PreOpenControlInventory(token, epoch, hash); err != nil {
		return err
	}
	shards := s.args.Origin.args.Seal.args.Shards
	for index, owner := range []SetupPreOpenEffectInventoryReader{s.preOpenOwners.Administrative, s.preOpenOwners.Value, s.preOpenOwners.Emergency} {
		inventory, err := owner.ReadPreOpenEffectInventory(bytes.Clone(token), epoch, bytes.Clone(hash))
		if err != nil || !validSetupOriginInventory(inventory, token, epoch, hash, shards) {
			return keepNodeLocalFault(err, errSetupControlCompletion)
		}
		// The first OPEN cannot inherit value work. Native value history
		// proves an explicit empty accumulator; keep the same invariant at
		// this join when the value owner is supplied through the interface.
		if index == 1 && len(inventory.Effects) != 0 {
			return errSetupControlCompletion
		}
	}
	return nil
}

// The adapter does not authenticate provenance itself: each native reader
// owns that proof. It independently refuses absent, stale or inconsistent
// observations and every missing per-target terminal item.
func validSetupOriginInventory(inventory *SetupOriginEffectInventory, token []byte, epoch uint64, hash []byte, shards uint32) bool {
	if inventory == nil || inventory.Effects == nil || inventory.Epoch != epoch ||
		!bytes.Equal(inventory.Token, token) || !bytes.Equal(inventory.CEBHash, hash) ||
		len(inventory.CompleteProof) != len(hash) {
		return false
	}
	for i, effect := range inventory.Effects {
		if len(effect.Identity) != len(hash) || (i > 0 && bytes.Compare(inventory.Effects[i-1].Identity, effect.Identity) >= 0) ||
			len(effect.Targets) == 0 || len(effect.Targets) != len(effect.TerminalProofs) {
			return false
		}
		for j, target := range effect.Targets {
			if target >= shards || (j > 0 && effect.Targets[j-1] >= target) || len(effect.TerminalProofs[j]) != len(hash) {
				return false
			}
		}
	}
	return true
}

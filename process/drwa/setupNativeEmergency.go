package drwa

import (
	"bytes"

	"github.com/multiversx/mx-chain-core-go/core"
)

// BindNativeSetupEmergency connects the classified metachain's setup
// consumers to its original finality class registry. It cannot register a
// class, supply an inception policy or admit a carrier price. If the exact
// class is not installed, setup remains available but OPEN stays closed.
func (s *SetupOperations) BindNativeSetupEmergency(importer *FinalityImport) error {
	if s == nil || !s.preOpenInventoryRequired || s.nativeOpenOwnersRequired ||
		s.admin != nil || s.emergency != nil || s.fences != nil || s.preOpenOwners != nil || importer == nil ||
		importer.args.SelfShardID != core.MetachainShardId {
		return ErrSetupTransition
	}
	o := s.args.Origin
	if o == nil || o.args.Host.args.Block != importer || o.args.Funding.args.Block != importer ||
		o.codec.state.accounts != importer.args.Accounts {
		return ErrSetupTransition
	}
	class := importer.args.Classes[EmergencyHeadKeyPrefix]
	if class == nil {
		s.nativeOpenOwnersRequired = true
		return nil
	}
	owner, ok := class.(*EmergencyHeadOwner)
	if !ok || owner == nil || owner.args.Accounts != importer.args.Accounts ||
		owner.args.Coordinator.SelfId() != core.MetachainShardId ||
		owner.args.Coordinator.NumberOfShards() != o.args.Seal.args.Shards ||
		owner.codec.maxBytes != o.codec.maxBytes || owner.importer != nil && owner.importer != importer {
		return ErrSetupTransition
	}
	history := owner.history
	if history != nil && (history.owner != owner || history.funding != o.args.Funding || history.reader != o.args.Host) {
		return ErrSetupTransition
	}
	if owner.importer == nil {
		if err := owner.BindFinalityImport(importer); err != nil {
			return err
		}
	}
	if history == nil {
		history = &emergencyReplication{owner: owner, funding: o.args.Funding, reader: o.args.Host}
		if err := history.bindHistory(); err != nil {
			return err
		}
	}
	if owner.firstHeadRequired {
		// A factory-selected native route must reserve the complete fanout
		// in its original transaction; legacy post-head dispatch has no
		// authority to fund this first head (Part A §4.11, §7.5).
		history.prepaidRequired = true
	}
	verifier, err := NewSetupTokenEmergencyVerifier(&setupNativeEmergencyReader{origin: o, history: history})
	if err != nil {
		return err
	}
	s.emergency = verifier
	s.nativeEmergencyHistory = history
	s.nativeOpenOwnersRequired = true
	return nil
}

// setupNativeEmergencyReader binds the explicit FINAL token head to the
// current setup owner's CEB and the very same historical replication owner
// whose complete terminal inventory OPEN must independently establish.
type setupNativeEmergencyReader struct {
	origin  *SetupOrigin
	history *emergencyReplication
}

func (r *setupNativeEmergencyReader) IsInterfaceNil() bool { return r == nil }

func (r *setupNativeEmergencyReader) CurrentTokenEmergencyHead(token []byte) (*CurrentEmergencyHead, error) {
	if r == nil || r.origin == nil || r.history == nil || r.history.owner == nil {
		return nil, ErrEmergencyHead
	}
	o := r.history.owner
	if o.history != r.history || o.importer == nil || o.importer.args.Classes[EmergencyHeadKeyPrefix] != o {
		return nil, ErrEmergencyHead
	}
	epoch, lifecycle, hash, err := r.origin.args.Seal.current(token)
	if err != nil || epoch != registrationGenesisEpoch || lifecycle != "SETUP_SEALED" {
		return nil, keepNodeLocalFault(err, ErrEmergencyHead)
	}
	subject := EmergencyHeadSubject{Token: token, Subject: token, Scope: EmergencyTokenScope}
	ctx, err := o.args.Policy.CurrentEmergencyContext(subject)
	if err != nil || ctx.CEBEpoch != epoch || !bytes.Equal(ctx.CEBHash, hash) ||
		ctx.Lifecycle != lifecycle || ctx.Plane != "NORMAL" {
		return nil, keepNodeLocalFault(err, ErrEmergencyHead)
	}
	profile, err := o.profile(ctx.Profile)
	if err != nil || !localnetEmergencyProfileMatches(profile) {
		return nil, keepNodeLocalFault(err, ErrEmergencyHead)
	}
	key, err := o.key(subject)
	if err != nil {
		return nil, err
	}
	pendingKey, err := o.heads.key("pending", key)
	if err != nil {
		return nil, err
	}
	pending, err := o.heads.read(pendingKey)
	if err != nil || len(pending) != 0 {
		return nil, keepNodeLocalFault(err, ErrEmergencyHead)
	}
	candidate, _, err := o.currentCandidate(subject)
	if err != nil || candidate == nil || candidate.context.CEBEpoch != epoch ||
		!bytes.Equal(candidate.context.CEBHash, hash) || !bytes.Equal(candidate.context.Profile, ctx.Profile) ||
		!bytes.Equal(candidate.head.Profile, ctx.Profile) {
		return nil, keepNodeLocalFault(err, ErrEmergencyHead)
	}
	return &CurrentEmergencyHead{Token: bytes.Clone(candidate.head.Token), Subject: bytes.Clone(candidate.head.Subject),
		Scope: candidate.head.Scope, Active: candidate.head.Active, MaskEmpty: candidate.head.Mask == 0}, nil
}

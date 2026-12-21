package drwa

import (
	"bytes"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// BindFirstHeadSource installs only the metachain's appointed native source.
// The finality class is already registered against this same account store.
func (o *EmergencyHeadOwner) BindFirstHeadSource(source SetupEmergencyFirstHeadSource) error {
	if o == nil || o.importer == nil || o.firstHeadSource != nil || check.IfNil(source) ||
		o.args.Coordinator.SelfId() != core.MetachainShardId ||
		o.importer.args.Classes[EmergencyHeadKeyPrefix] != o {
		return ErrEmergencyHead
	}
	o.firstHeadSource = source
	return nil
}

// firstHeadAdmission combines the authenticated signed CEB and SETUP
// entitlement with the exclusive native head owner's current predecessor.
// Absence of either native key alone is never a never-established proof.
func (o *EmergencyHeadOwner) firstHeadAdmission(token []byte, staged *emergencyCandidate) (*SetupEmergencyInitializationAdmission, error) {
	if o == nil || o.importer == nil || o.history == nil || o.history.owner != o ||
		o.history.funding == nil || o.history.funding.args.Block != o.importer ||
		check.IfNil(o.firstHeadSource) ||
		o.args.Coordinator.SelfId() != core.MetachainShardId || !vmcommon.ValidateToken(token) {
		return nil, ErrEmergencyHead
	}
	var admitted *SetupEmergencyInitializationAdmission
	err := verifyRegistrationState(o.heads.boundary.stores, func() error {
		observed, e := o.firstHeadSource.FirstTokenHeadAdmission(bytes.Clone(token))
		if e != nil || observed == nil || !bytes.Equal(observed.Token, token) ||
			observed.CEBEpoch != 1 || len(observed.CEBHash) != o.codec.hasher.Size() ||
			len(observed.AuthorityVersion) == 0 || len(observed.Authorization) == 0 ||
			!observed.CurrentCEBAuthenticated || !observed.SETUPEntitlementAuthenticated ||
			!observed.NeverEstablished || !observed.NoPendingSuccessor {
			return keepNodeLocalFault(e, ErrEmergencyHead)
		}
		subject := EmergencyHeadSubject{Token: token, Scope: EmergencyTokenScope, Subject: token}
		ctx, e := o.args.Policy.CurrentEmergencyContext(subject)
		if e != nil || ctx.CEBEpoch != observed.CEBEpoch || !bytes.Equal(ctx.CEBHash, observed.CEBHash) ||
			ctx.Lifecycle != "SETUP" || ctx.Plane != "NORMAL" || len(ctx.Profile) == 0 {
			return keepNodeLocalFault(e, ErrEmergencyHead)
		}
		profile, e := o.profile(ctx.Profile)
		if e != nil || profile.FirstVersion != 1 {
			return keepNodeLocalFault(e, ErrEmergencyHead)
		}
		key, e := o.key(subject)
		if e != nil {
			return e
		}
		final, _, e := o.heads.final(key)
		if e != nil || len(final) != 0 {
			return keepNodeLocalFault(e, ErrEmergencyHead)
		}
		pendingKey, e := o.heads.key("pending", key)
		if e != nil {
			return e
		}
		pending, e := o.heads.read(pendingKey)
		if e != nil || len(pending) != 0 {
			return keepNodeLocalFault(e, ErrEmergencyHead)
		}
		// An earlier first head may have been retained even if an unsafe
		// native reset removed the current key. Never treat that history as
		// an empty predecessor.
		historyKey, e := o.history.historyKey(subject, profile.FirstVersion)
		if e != nil {
			return ErrEmergencyHead
		}
		historical, e := o.heads.read(historyKey)
		if e != nil {
			return keepNodeLocalFault(e, ErrEmergencyHead)
		}
		if len(historical) != 0 {
			// The selected funded ingress reserves this exact first version
			// before FinalityImport.Admit. Accept only its unpromoted prepaid
			// candidate in the same journal; an old retained head is never an
			// empty predecessor (Part A §4.11, lines 4582-4604).
			if staged == nil || !o.history.prepaidRequired {
				return ErrEmergencyHead
			}
			f, e := o.history.funding.codec.unframe(historical, 3)
			if e != nil || len(f[2]) != 1 || f[2][0] != 0 {
				return ErrEmergencyHead
			}
			kept, e := o.decodeFinalCandidate(key, f[0])
			if e != nil {
				return ErrEmergencyHead
			}
			keptRaw, e := o.encodeCandidate(kept)
			if e != nil {
				return ErrEmergencyHead
			}
			stagedRaw, e := o.encodeCandidate(*staged)
			if e != nil || !bytes.Equal(keptRaw, stagedRaw) {
				return ErrEmergencyHead
			}
		}
		copy := *observed
		copy.Token, copy.CEBHash = bytes.Clone(observed.Token), bytes.Clone(observed.CEBHash)
		copy.AuthorityVersion, copy.Authorization = bytes.Clone(observed.AuthorityVersion), bytes.Clone(observed.Authorization)
		admitted = &copy
		return nil
	})
	if err != nil {
		return nil, keepNodeLocalFault(err, ErrEmergencyHead)
	}
	return admitted, nil
}

// FirstTokenHeadAdmission implements the existing setup initializer's native
// proof. The writer repeats it inside the original rollback journal.
func (o *EmergencyHeadOwner) FirstTokenHeadAdmission(token []byte) (*SetupEmergencyInitializationAdmission, error) {
	return o.firstHeadAdmission(token, nil)
}

// InitializeFirstTokenHead stages only version-one inactive TOKEN state. The
// finality owner rechecks the exact source, predecessor and pending key inside
// its original native journal before any gas debit or head write. Canonical
// promotion and shard application remain the existing native importer route.
func (o *EmergencyHeadOwner) InitializeFirstTokenHead(token []byte, epoch uint64, hash []byte) error {
	// The selected native ingress owns prepaid full-fanout funding and calls
	// stageTokenPrepaid. This helper cannot charge that reservation from its
	// narrower setup interface, so it refuses once that route is installed.
	if o == nil || o.history == nil || o.history.prepaidRequired {
		return ErrEmergencyHead
	}
	first, err := o.firstHeadAdmission(token, nil)
	if err != nil || first.CEBEpoch != epoch || !bytes.Equal(first.CEBHash, hash) {
		return keepNodeLocalFault(err, ErrEmergencyHead)
	}
	proposal := EmergencyHeadProposal{
		EmergencyHeadSubject: EmergencyHeadSubject{Token: bytes.Clone(token), Subject: bytes.Clone(token), Scope: EmergencyTokenScope},
		Operation:            EmergencyInitialize, AuthorityVersion: first.AuthorityVersion,
		Authorization: first.Authorization,
	}
	return o.StageToken(proposal, func(gas uint64) error {
		return o.firstHeadSource.ChargeFirstTokenHead(bytes.Clone(token), gas)
	})
}

var _ SetupEmergencyInitializationOwner = (*EmergencyHeadOwner)(nil)

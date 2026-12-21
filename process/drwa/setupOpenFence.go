package drwa

import (
	"bytes"

	"github.com/multiversx/mx-chain-core-go/core/check"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// SetupCurrentFenceBinding is an observation of the canonical current
// token-control state, not a caller input or a wire format. The owning
// requalification/recovery reader must establish all explicit facts, and
// derive the complete required root lineage roster from the current binding.
type SetupCurrentFenceBinding struct {
	Token, CEBHash                             []byte
	CEBEpoch                                   uint64
	PreparedOwnerAbsent, RecoveryFenceInactive bool
	// A non-nil empty list is an explicit, owner-established empty roster;
	// a nil list is unavailable, never an empty roster.
	RootLineages [][]byte
}

// SetupCurrentRootFence is the canonical root owner's current observation.
type SetupCurrentRootFence struct {
	Lineage  []byte
	Inactive bool
}

// SetupCurrentFenceReader owns the current binding and exact required
// lineage set. Historical, pending and caller-provided records must not be
// served. Missing owner/current head is nil/error, not a negative fact.
type SetupCurrentFenceReader interface {
	CurrentSetupFenceBinding(token []byte) (*SetupCurrentFenceBinding, error)
	CurrentSetupRootFence(lineage []byte) (*SetupCurrentRootFence, error)
	IsInterfaceNil() bool
}

// SetupCurrentFenceVerifier implements Q11's explicit current-binding and
// lineage-set check. Its owning state source remains a required dependency.
type SetupCurrentFenceVerifier struct {
	reader                       SetupCurrentFenceReader
	rootCheck                    *RootOpenFenceCheck
	maxLineages, maxLineageBytes int
}

func NewSetupCurrentFenceVerifier(reader SetupCurrentFenceReader, maxLineages, maxLineageBytes int) (*SetupCurrentFenceVerifier, error) {
	if check.IfNil(reader) || maxLineages <= 0 || maxLineageBytes <= 0 {
		return nil, ErrSetupOpenFence
	}
	v := &SetupCurrentFenceVerifier{reader: reader, maxLineages: maxLineages, maxLineageBytes: maxLineageBytes}
	// The existing requalification host owns the complete current root
	// applicability read. Do not accept a separately injected root checker.
	// Legacy component readers remain usable for their original checks;
	// the classified construction requires this additional capability.
	if native, ok := reader.(*requalificationRecords); ok {
		// The native host has the forwarding method even when its root
		// owner only implements the legacy view. Retain the classified
		// construction refusal until that owner has the typed capability.
		if host, ok := native.host.(*nativeRequalificationHost); ok && host.rootEffectivityReader() == nil {
			return v, nil
		}
		if roots, ok := native.host.(RootEffectivityReader); ok && !check.IfNil(roots) {
			v.rootCheck = &RootOpenFenceCheck{reader: roots}
		}
	}
	return v, nil
}

func (v *SetupCurrentFenceVerifier) IsInterfaceNil() bool { return v == nil }

func (v *SetupCurrentFenceVerifier) VerifyNoProhibitedOwnerOrFence(token []byte, epoch uint64, cebHash []byte) error {
	if v == nil || check.IfNil(v.reader) || !vmcommon.ValidateToken(token) || epoch == 0 || len(cebHash) == 0 {
		return ErrSetupOpenFence
	}
	b, err := v.reader.CurrentSetupFenceBinding(bytes.Clone(token))
	if err != nil || b == nil || !bytes.Equal(b.Token, token) || b.CEBEpoch != epoch || !bytes.Equal(b.CEBHash, cebHash) ||
		!b.PreparedOwnerAbsent || !b.RecoveryFenceInactive || b.RootLineages == nil || len(b.RootLineages) > v.maxLineages {
		return keepNodeLocalFault(err, ErrSetupOpenFence)
	}
	// Freeze the entire canonical roster before invoking any root owner.
	lineages := make([][]byte, len(b.RootLineages))
	for i, lineage := range b.RootLineages {
		if len(lineage) == 0 || len(lineage) > v.maxLineageBytes || (i > 0 && bytes.Compare(lineages[i-1], lineage) >= 0) {
			return ErrSetupOpenFence
		}
		lineages[i] = bytes.Clone(lineage)
	}
	for _, lineage := range lineages {
		root, e := v.reader.CurrentSetupRootFence(bytes.Clone(lineage))
		if e != nil || root == nil || !bytes.Equal(root.Lineage, lineage) || !root.Inactive {
			return keepNodeLocalFault(e, ErrSetupOpenFence)
		}
	}
	// Q11 A: typed root effectivity is an additional current-state
	// condition, not a replacement for prepared-owner or recovery checks.
	if v.rootCheck != nil {
		if err = v.rootCheck.VerifyNoBlockingRootFence(token, epoch, cebHash); err != nil {
			return keepNodeLocalFault(err, ErrSetupOpenFence)
		}
	}
	return nil
}

var _ SetupOpenFenceVerifier = (*SetupCurrentFenceVerifier)(nil)

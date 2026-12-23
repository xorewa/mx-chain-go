package drwa

import (
	"bytes"

	"github.com/multiversx/mx-chain-core-go/core/check"
)

// These are the independent verified premises of P07. They do not grant
// authority to the caller of the records owner. In particular a reservation
// must be made by the resource owner inside the records owner's journal.
type requalificationTransitionVerifier interface {
	Verify(context *HeaderTimeContext, prior, next, evidence []byte) error
	IsInterfaceNil() bool
}

type requalificationReservationOwner interface {
	Reserve(prior, next []byte) error
	ReserveEpoch(token, prior, reservation []byte) error
	IsInterfaceNil() bool
}

type requalificationPlaneReader interface {
	CurrentPlane() (string, error)
	IsInterfaceNil() bool
}

// Root applicability is supplied by the canonical root/profile owner; nil
// is unknown, never an empty required roster. Do not derive a wire identity
// for root lineages from an enum or an unverified caller argument.
type requalificationRootReader interface {
	CurrentRootLineages(token []byte, epoch uint64, hash []byte) ([][]byte, error)
	CurrentRoot(lineage []byte) (*SetupCurrentRootFence, error)
	IsInterfaceNil() bool
}

// The native host binds the existing P07/P11 canonical readers to the
// independently verified premises. The recovery head is read from the same
// accounts boundary as the CEB and requalification head, not from a supplied
// boolean. No default authority, plane, root or reservation implementation.
type nativeRequalificationHost struct {
	current *currentLifecycleReader
	requalificationTransitionVerifier
	requalificationReservationOwner
	requalificationPlaneReader
	roots requalificationRootReader
}

func newNativeRequalificationHost(current *currentLifecycleReader, verifier requalificationTransitionVerifier, reserve requalificationReservationOwner, plane requalificationPlaneReader, roots requalificationRootReader) (*nativeRequalificationHost, error) {
	if current == nil || check.IfNil(verifier) || check.IfNil(reserve) || check.IfNil(plane) || check.IfNil(roots) {
		return nil, errRequalification
	}
	return &nativeRequalificationHost{current, verifier, reserve, plane, roots}, nil
}

func (h *nativeRequalificationHost) IsInterfaceNil() bool { return h == nil }

// The typed effectivity view must come from the same root/profile owner as
// the legacy byte roster. A legacy-only source cannot establish this view.
func (h *nativeRequalificationHost) rootEffectivityReader() RootEffectivityReader {
	if h == nil {
		return nil
	}
	roots, ok := h.roots.(RootEffectivityReader)
	if !ok || check.IfNil(roots) {
		return nil
	}
	return roots
}

// ReadVerifiedRootEffectivity keeps Q11's typed observation on the same
// native accounts boundary as the other current-fence reads. The root owner
// supplies the verified lineage roster; no byte-to-enum mapping is inferred.
func (h *nativeRequalificationHost) ReadVerifiedRootEffectivity(token []byte, epoch uint64, hash []byte) (RootEffectivitySnapshot, error) {
	roots := h.rootEffectivityReader()
	if roots == nil || h.current == nil || h.current.boundary == nil || len(h.current.boundary.stores) == 0 {
		return RootEffectivitySnapshot{}, ErrRootEffectivity
	}
	var snapshot RootEffectivitySnapshot
	err := verifyReadOnlyNativeState(h.current.boundary.stores, func() error {
		var err error
		snapshot, err = roots.ReadVerifiedRootEffectivity(bytes.Clone(token), epoch, bytes.Clone(hash))
		return err
	}, ErrRootEffectivity)
	if err != nil {
		return RootEffectivitySnapshot{}, err
	}
	return snapshot, nil
}

func (h *nativeRequalificationHost) CurrentFences(token []byte, epoch uint64, hash []byte) (bool, [][]byte, error) {
	var roster [][]byte
	c := h.current.current
	err := verifyRegistrationState(h.current.boundary.stores, func() error {
		if err := verifyInactiveRecoveryAt(c.codec, c, h.current.boundary.stores, token, epoch, hash); err != nil {
			return err
		}
		roots, err := h.roots.CurrentRootLineages(bytes.Clone(token), epoch, bytes.Clone(hash))
		if err != nil || roots == nil {
			return keepNodeLocalFault(err, errRequalification)
		}
		if _, err = c.codec.frame(roots...); err != nil {
			return err
		}
		roster = make([][]byte, len(roots))
		for i, root := range roots {
			if len(root) == 0 || i > 0 && bytes.Compare(roster[i-1], root) >= 0 {
				return errRequalification
			}
			roster[i] = bytes.Clone(root)
		}
		return nil
	})
	if err != nil {
		return false, nil, err
	}
	return true, roster, nil
}

func (h *nativeRequalificationHost) CurrentRoot(lineage []byte) (*SetupCurrentRootFence, error) {
	var result *SetupCurrentRootFence
	err := verifyRegistrationState(h.current.boundary.stores, func() error {
		root, err := h.roots.CurrentRoot(bytes.Clone(lineage))
		if err != nil || root == nil || len(lineage) == 0 || !bytes.Equal(root.Lineage, lineage) {
			return keepNodeLocalFault(err, errRequalification)
		}
		result = &SetupCurrentRootFence{Lineage: bytes.Clone(root.Lineage), Inactive: root.Inactive}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

// Use the same P07 records owner as the recovery writer, setup fence and
// convergence paths. Construction is local: it does not install any route
// or allocate a class, and it cannot substitute for the missing suppliers.
func newNativeRequalificationRecords(current *currentLifecycleReader, gas *governedActionRecords, class []byte, phaseHost convergenceHost, verifier requalificationTransitionVerifier, reserve requalificationReservationOwner, plane requalificationPlaneReader, roots requalificationRootReader) (*requalificationRecords, error) {
	host, err := newNativeRequalificationHost(current, verifier, reserve, plane, roots)
	if err != nil {
		return nil, err
	}
	return newRequalificationRecords(current, host, gas, class, phaseHost)
}

// initializeNativeInception runs both explicit SETUP writers inside the
// activation owner's existing operation. The same current token/CEB and
// journal cover the two writes and their reservations.
func (r *requalificationRecords) initializeNativeInception(ctx *HeaderTimeContext, token, hash, preparedEvidence, recoveryEvidence []byte) error {
	if _, err := r.initializeInOperation(ctx, token, hash, preparedEvidence); err != nil {
		return err
	}
	_, err := r.recovery.initializeInOperation(ctx, token, hash, recoveryEvidence)
	return err
}

var _ requalificationHost = (*nativeRequalificationHost)(nil)
var _ RootEffectivityReader = (*nativeRequalificationHost)(nil)

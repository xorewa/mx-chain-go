package drwa

import (
	"bytes"
	"encoding/binary"

	"github.com/multiversx/mx-chain-core-go/core/check"
)

// NativeSetupInceptionEvidence is the native owner's read of the two inception
// premises at the evaluated header. The existing P07 and P11 hosts authenticate
// these bytes for their exact proposed heads and reserve their resources.
type NativeSetupInceptionEvidence interface {
	ReadInceptionEvidence(ctx *HeaderTimeContext, token, cebHash []byte) (prepared, recovery []byte, err error)
	IsInterfaceNil() bool
}

// NativeSetupInceptionLeaseOwner constructs the linked C7 owners for the
// current classifier candidate. It may read the candidate's state while
// assembling the owners. The callback must not write any state.
type NativeSetupInceptionLeaseOwner func(boundary *RollbackContainment) (*SetupCurrentFenceVerifier, NativeSetupInceptionEvidence, error)

// NativeSetupInception joins the same owner graph required by classified
// setup to the original activation journal.
type NativeSetupInception struct {
	setup            *SetupOperations
	owner            NativeSetupInceptionLeaseOwner
	privateSelection *NativePrivateProducerBinding
}

// BindPrivateSelection pins the selected OP04 token and current CEB at the
// first activation consumer. Roster applicability is checked by the native
// readback; this method does not appoint a supplier or admit a status record.
func (i *NativeSetupInception) BindPrivateSelection(binding NativePrivateProducerBinding) error {
	if i == nil || i.privateSelection != nil || len(binding.TokenID) == 0 ||
		len(binding.IntentID) == 0 || len(binding.CEBHash) == 0 || binding.RosterSetID == "" {
		return ErrNativeC7Binding
	}
	copy := binding.clone()
	i.privateSelection = &copy
	return nil
}

// NewNativeSetupInception binds an already linked setup owner for a single
// boundary. Reconstructed native candidates use NewLeaseNativeSetupInception.
func NewNativeSetupInception(setup *SetupOperations, evidence NativeSetupInceptionEvidence) (*NativeSetupInception, error) {
	if setup == nil || check.IfNil(evidence) {
		return nil, ErrSetupOpenFence
	}
	if err := setup.verifyNativeOpenFenceOwner(setup.fences); err != nil {
		return nil, err
	}
	return NewLeaseNativeSetupInception(setup, func(_ *RollbackContainment) (*SetupCurrentFenceVerifier, NativeSetupInceptionEvidence, error) {
		fence, ok := setup.fences.(*SetupCurrentFenceVerifier)
		if !ok {
			return nil, nil, ErrSetupOpenFence
		}
		return fence, evidence, nil
	})
}

// NewLeaseNativeSetupInception requires the owner of the live activation
// boundary. Installing C7 does not register an OPEN fence supplier.
func NewLeaseNativeSetupInception(setup *SetupOperations, owner NativeSetupInceptionLeaseOwner) (*NativeSetupInception, error) {
	if setup == nil || !setup.nativeOpenOwnersRequired || owner == nil {
		return nil, ErrSetupOpenFence
	}
	return &NativeSetupInception{setup: setup, owner: owner}, nil
}

func (i *NativeSetupInception) initialize(call LeaseOperationCall, activationGAS *governedActionRecords, token, hash []byte) error {
	if i.privateSelection != nil && (!bytes.Equal(token, i.privateSelection.TokenID) ||
		!bytes.Equal(hash, i.privateSelection.CEBHash)) {
		return ErrNativeC7Binding
	}
	return call.Operation.withWrite(call.Boundary, call.Accounts, func() error {
		var fences *SetupCurrentFenceVerifier
		var owner *requalificationRecords
		var prepared, recovery []byte
		err := verifyRegistrationState(call.Boundary.stores, func() error {
			var evidence NativeSetupInceptionEvidence
			var bindErr error
			fences, evidence, bindErr = i.owner(call.Boundary)
			if bindErr != nil {
				return bindErr
			}
			if check.IfNil(evidence) {
				return ErrSetupOpenFence
			}
			if bindErr = i.setup.verifyNativeOpenFenceOwner(fences); bindErr != nil {
				return bindErr
			}
			owner = fences.reader.(*requalificationRecords)
			host, ok := owner.host.(*nativeRequalificationHost)
			if !ok || host.current != owner.current || owner.current.boundary != call.Boundary ||
				owner.gate.codec.state.accounts != call.Accounts || !bytes.Equal(owner.gas.domain, activationGAS.domain) ||
				owner.gas.total != activationGAS.total || owner.gas.ordinary != activationGAS.ordinary || owner.gas.protected != activationGAS.protected {
				return ErrSetupOpenFence
			}
			if bindErr = owner.verifyInceptionGAS(token); bindErr != nil {
				return bindErr
			}
			prepared, recovery, bindErr = evidence.ReadInceptionEvidence(call.Context, bytes.Clone(token), bytes.Clone(hash))
			return bindErr
		})
		if err != nil {
			return err
		}
		if err = owner.initializeNativeInception(call.Context, token, hash, prepared, recovery); err != nil {
			return err
		}
		return fences.VerifyNoProhibitedOwnerOrFence(token, registrationGenesisEpoch, hash)
	})
}

// verifyInceptionGAS reads the explicit epoch-one counters written by this
// activation from the linked GAS owner and rejects missing or live state.
func (r *requalificationRecords) verifyInceptionGAS(token []byte) error {
	g := r.gas
	occupancy, err := g.liveTokenActions(token)
	if err != nil || len(occupancy.members) != 0 {
		return keepNodeLocalFault(err, errGovernedActionRecord)
	}
	subject, err := g.governedSubject(governedSubjectToken, token)
	if err != nil {
		return err
	}
	classes := r.recovery.classes
	for _, class := range [][]byte{r.class, classes.pa, classes.pr, classes.both} {
		if err = g.checkSubject(subject, class, token); err != nil {
			return err
		}
		key, keyErr := g.key("nonce", g.domain, subject, class)
		if keyErr != nil {
			return keyErr
		}
		nonce, readErr := g.read(key)
		if readErr != nil || len(nonce) != 8 || binary.BigEndian.Uint64(nonce) != 0 {
			return keepNodeLocalFault(readErr, errGovernedActionRecord)
		}
	}
	return nil
}

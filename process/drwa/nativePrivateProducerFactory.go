package drwa

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-go/state"
)

// ErrNativePrivateProducerInputs is the refusal for an unappointed part of
// the production P07/P11 graph. It does not assign a class, purpose or owner.
var ErrNativePrivateProducerInputs = errors.New("DRWA private P07/P11 producer inputs unavailable")

// NativePrivateProducerInputs names every independent source of the private
// requalification/recovery graph. The factory holds a snapshot of this
// package before it publishes the setup/finality owner. No field has a default.
// The appointed source implementations remain responsible for authenticating
// their native facts in the original operation boundary.
type NativePrivateProducerInputs struct {
	// C7RawSHA256 binds this package to the exact externally pinned raw bundle
	// accepted by the factory. A decoded or reserialized bundle is not a pin.
	C7RawSHA256               [32]byte
	SelectedC7                NativePrivateProducerBinding
	ProtectedGASHost          governedActionHost
	ProtectedProgrammeScopes  protectedProgrammeScopes
	ProtectedAuthorityReader  scopedAuthorityReader
	ProtectedAuthorityMembers uint64
	ProtectedAuthorityProofs  uint64
	ProtectedAuthorityBytes   uint64
	ProtectedAuthorityLife    HeaderMilliseconds
	ProtectedRetainedBytes    uint64

	RequalificationClass       []byte
	RequalificationVerifier    requalificationTransitionVerifier
	RequalificationReservation requalificationReservationOwner
	Plane                      requalificationPlaneReader
	Roots                      requalificationRootReader
	RecoveryHost               programmeRecoveryHost
	RecoveryPAClass            []byte
	RecoveryPRClass            []byte
	RecoveryBothClass          []byte
	ProgrammeAdminPurpose      []byte
	ProgrammeRecoveryPurpose   []byte
	InceptionEvidence          NativeSetupInceptionEvidence
	MaxRootLineages            int
	MaxRootLineageBytes        int
}

// NativePrivateProducerBinding is the independently selected OP04 tuple. The
// bundle must agree with it; the bundle cannot select its own token or roster.
type NativePrivateProducerBinding struct {
	TokenID, IntentID, CEBHash []byte
	RosterSetID                string
	RosterVersion              uint64
}

func (b NativePrivateProducerBinding) clone() NativePrivateProducerBinding {
	b.TokenID = bytes.Clone(b.TokenID)
	b.IntentID = bytes.Clone(b.IntentID)
	b.CEBHash = bytes.Clone(b.CEBHash)
	return b
}

// Clone detaches the selected class and purpose bytes. Interface owners are
// held by identity; their appointed implementations own their live facts.
func (in *NativePrivateProducerInputs) Clone() *NativePrivateProducerInputs {
	if in == nil {
		return nil
	}
	out := *in
	out.SelectedC7 = in.SelectedC7.clone()
	out.RequalificationClass = bytes.Clone(in.RequalificationClass)
	out.RecoveryPAClass = bytes.Clone(in.RecoveryPAClass)
	out.RecoveryPRClass = bytes.Clone(in.RecoveryPRClass)
	out.RecoveryBothClass = bytes.Clone(in.RecoveryBothClass)
	out.ProgrammeAdminPurpose = bytes.Clone(in.ProgrammeAdminPurpose)
	out.ProgrammeRecoveryPurpose = bytes.Clone(in.ProgrammeRecoveryPurpose)
	return &out
}

func (in *NativePrivateProducerInputs) validate() error {
	if in == nil {
		return fmt.Errorf("%w: input package missing", ErrNativePrivateProducerInputs)
	}
	if in.C7RawSHA256 == [32]byte{} {
		return fmt.Errorf("%w: selected C7 raw bundle pin missing", ErrNativePrivateProducerInputs)
	}
	if len(in.SelectedC7.TokenID) == 0 || len(in.SelectedC7.IntentID) == 0 ||
		len(in.SelectedC7.CEBHash) == 0 || in.SelectedC7.RosterSetID == "" {
		return fmt.Errorf("%w: independently selected C7 token, intent, CEB and roster missing", ErrNativePrivateProducerInputs)
	}
	for _, source := range []struct {
		name  string
		value check.NilInterfaceChecker
	}{
		{"protected GAS host", in.ProtectedGASHost},
		{"protected programme scopes", in.ProtectedProgrammeScopes},
		{"protected authority reader", in.ProtectedAuthorityReader},
		{"P07 transition verifier", in.RequalificationVerifier},
		{"P07 reservation owner", in.RequalificationReservation},
		{"native plane reader", in.Plane},
		{"native rooted effectivity reader", in.Roots},
		{"P11 recovery verifier", in.RecoveryHost},
		{"same-token inception evidence", in.InceptionEvidence},
	} {
		if check.IfNil(source.value) {
			return fmt.Errorf("%w: %s missing", ErrNativePrivateProducerInputs, source.name)
		}
	}
	if _, ok := in.Roots.(RootEffectivityReader); !ok {
		return fmt.Errorf("%w: typed native rooted effectivity missing", ErrNativePrivateProducerInputs)
	}
	for _, field := range []struct {
		name  string
		value uint64
	}{
		{"protected authority member bound", in.ProtectedAuthorityMembers},
		{"protected authority proof bound", in.ProtectedAuthorityProofs},
		{"protected authority byte bound", in.ProtectedAuthorityBytes},
		{"protected authority lifetime", uint64(in.ProtectedAuthorityLife)},
		{"protected retained byte share", in.ProtectedRetainedBytes},
	} {
		if field.value == 0 {
			return fmt.Errorf("%w: %s missing", ErrNativePrivateProducerInputs, field.name)
		}
	}
	for _, field := range []struct {
		name  string
		value []byte
	}{
		{"P07 class", in.RequalificationClass},
		{"P11 PA class", in.RecoveryPAClass},
		{"P11 PR class", in.RecoveryPRClass},
		{"P11 combined class", in.RecoveryBothClass},
		{"programme administration purpose", in.ProgrammeAdminPurpose},
		{"programme recovery purpose", in.ProgrammeRecoveryPurpose},
	} {
		if len(field.value) == 0 {
			return fmt.Errorf("%w: %s missing", ErrNativePrivateProducerInputs, field.name)
		}
	}
	if in.MaxRootLineages <= 0 || in.MaxRootLineageBytes <= 0 {
		return fmt.Errorf("%w: root lineage bounds missing", ErrNativePrivateProducerInputs)
	}
	return nil
}

// NewNativePrivateProducerLease is the factory's constructor for the same
// candidate store and original activation journal. It creates no route or
// protected record at factory time. Each call constructs the protected GAS,
// P07 and P11 owners from these appointed inputs and the actual lease.
func NewNativePrivateProducerLease(setup *SetupOperations, activation *ActivationIngress,
	accounts state.AccountsAdapter, time HeaderTimeSource, in *NativePrivateProducerInputs) (NativeSetupInceptionLeaseOwner, error) {
	if err := in.validate(); err != nil {
		return nil, err
	}
	if setup == nil || activation == nil || !activation.args.RequireNativeInception ||
		activation.args.Inception != nil || activation.args.Registration != setup.args.Registration ||
		!setup.nativeOpenOwnersRequired || setup.args.Registration == nil ||
		setup.args.Origin == nil || setup.args.Origin.codec == nil ||
		setup.args.Origin.codec.state == nil || setup.args.Origin.args.Seal == nil ||
		setup.args.Origin.args.Seal.args.Dependencies == nil ||
		setup.args.Origin.args.Seal.args.Dependencies.current == nil ||
		check.IfNil(accounts) || check.IfNil(time) || time.GetAccountsAdapter() != accounts ||
		setup.args.Origin.codec.state.accounts != accounts || check.IfNil(activation.args.Host) {
		return nil, fmt.Errorf("%w: factory activation, setup or native boundary missing", ErrNativePrivateProducerInputs)
	}
	selected := in.Clone()
	return func(boundary *RollbackContainment) (*SetupCurrentFenceVerifier, NativeSetupInceptionEvidence, error) {
		if boundary == nil {
			return nil, nil, fmt.Errorf("%w: original lease boundary missing", ErrNativePrivateProducerInputs)
		}
		r := setup.args.Registration.args
		classes, err := CommittedActionClasses(accounts, r.Marshaller, r.Hasher, r.RecordBytes)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: retained action classes: %w", ErrNativePrivateProducerInputs, err)
		}
		subjects := actionClassSubjects(classes)
		for _, class := range [][]byte{selected.RequalificationClass, selected.RecoveryPAClass,
			selected.RecoveryPRClass, selected.RecoveryBothClass} {
			subject, present := subjects[string(class)]
			if !present || subject.kind != governedSubjectToken || !subject.tokenAffecting {
				return nil, nil, fmt.Errorf("%w: selected token class absent from retained action classes", ErrNativePrivateProducerInputs)
			}
		}
		policy := protectedAdmissionPolicy{
			classes: [][]byte{selected.RecoveryPAClass, selected.RecoveryPRClass, selected.RecoveryBothClass},
			scopes:  selected.ProtectedProgrammeScopes, reader: selected.ProtectedAuthorityReader,
			limits: scopedAuthorityLimits{members: selected.ProtectedAuthorityMembers,
				proofs: selected.ProtectedAuthorityProofs, bytes: selected.ProtectedAuthorityBytes,
				lifetime: selected.ProtectedAuthorityLife}, retainedBytes: selected.ProtectedRetainedBytes,
		}
		gas, err := newProtectedGovernedActionRecords(accounts, boundary, r.Marshaller, r.Hasher,
			r.RecordBytes, r.Domain(), activation.args.Total, activation.args.Ordinary, activation.args.Protected,
			selected.ProtectedGASHost, time, subjects, policy)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: protected GAS construction: %w", ErrNativePrivateProducerInputs, err)
		}
		current, err := newCurrentLifecycleReader(setup.args.Origin.args.Seal.args.Dependencies.current,
			boundary, time, setup.args.Coordinator)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: same-boundary current CEB reader: %w", ErrNativePrivateProducerInputs, err)
		}
		requalification, err := newNativeRequalificationRecords(current, gas, selected.RequalificationClass,
			activation.args.Host, selected.RequalificationVerifier, selected.RequalificationReservation,
			selected.Plane, selected.Roots)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: P07 owner construction: %w", ErrNativePrivateProducerInputs, err)
		}
		_, err = newProgrammeRecoveryRecords(requalification, selected.RecoveryHost,
			recoveryClasses{selected.RecoveryPAClass, selected.RecoveryPRClass, selected.RecoveryBothClass},
			map[string][]byte{scopedPA: selected.ProgrammeAdminPurpose, scopedPR: selected.ProgrammeRecoveryPurpose})
		if err != nil {
			return nil, nil, fmt.Errorf("%w: P11 owner construction: %w", ErrNativePrivateProducerInputs, err)
		}
		fence, err := NewSetupCurrentFenceVerifier(requalification, selected.MaxRootLineages, selected.MaxRootLineageBytes)
		if err != nil || setup.verifyNativeOpenFenceOwner(fence) != nil {
			return nil, nil, fmt.Errorf("%w: linked setup fence construction", ErrNativePrivateProducerInputs)
		}
		return fence, selected.InceptionEvidence, nil
	}, nil
}

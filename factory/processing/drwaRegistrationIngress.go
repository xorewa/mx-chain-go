package processing

import (
	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/drwa"
)

// drwaRegistrationIngressInputs holds the explicit synthetic-only inputs
// for the registration ingress and its independently priced operations.
// A production profile or a pinned overlay without a classified section and
// nonzero certificate lifetime has no ingress. Numerical production values
// remain unresolved; the startup path supplies no defaults.
type drwaRegistrationIngressInputs struct {
	maxValidity uint64
	// intentGas is the price of retaining a bootstrap intent, likewise
	// undecided. Zero: registrations only, no bootstrap intent.
	intentGas uint64
	// installGas is the price of installing a registered token's programme
	// authority sets, likewise undecided. Zero: no installation operation.
	installGas uint64
	// withdrawGas is the price of an admission withdrawal, likewise
	// undecided. Zero: no withdrawal operation.
	withdrawGas uint64
	// cancelGas is the price of cancelling an unused Bootstrap Intent,
	// likewise undecided. Zero: no cancellation operation.
	cancelGas uint64
	// enrolGas is the price of a programme scope's enrolment from its
	// genesis-committed appointment (owner decisions 98 (a) and 114 item 3,
	// EXPERIMENTAL), likewise undecided. Zero: no enrolment operation.
	enrolGas uint64
	// admitGas is the price of recording an issuer's admission decision on
	// the experimental row of owner decision 114 item 4, likewise undecided.
	// Zero: no admission operation.
	admitGas uint64
	// Independent receipt allocation; absent in all existing profiles.
	nativeReceiptJournal *drwaNativeReceiptJournalInputs
}

// nativeReceiptJournalInputs retains the single registration switch owner.
func (pcf *processComponentsFactory) nativeReceiptJournalInputs() *drwaNativeReceiptJournalInputs {
	if pcf == nil || pcf.drwaRegistrationIngressInputs == nil {
		return nil
	}
	return pcf.drwaRegistrationIngressInputs.nativeReceiptJournal
}

// drwaFamilySupported says whether this node's native ESDT contract creates
// the family at the current epoch: the flags the registration endpoint itself
// requires (drwaRegistrationEndpoint.go).
func (pcf *processComponentsFactory) drwaFamilySupported(family []byte) bool {
	flags := pcf.coreData.EnableEpochsHandler()
	if !flags.IsFlagEnabled(common.ESDTFlag) {
		return false
	}
	switch string(family) {
	case core.FungibleESDT, core.SemiFungibleESDT:
		return true
	case core.MetaESDT:
		return flags.IsFlagEnabled(common.MetaESDTSetFlag)
	case core.NonFungibleESDTv2, core.DynamicNFTESDT, core.DynamicSFTESDT, core.DynamicMetaESDT:
		return flags.IsFlagEnabled(common.DynamicESDTFlag)
	}
	return false
}

// drwaFamilyNameBytes is the length of the longest native family name.
func drwaFamilyNameBytes() int {
	longest := 0
	for _, family := range []string{core.FungibleESDT, core.NonFungibleESDTv2, core.SemiFungibleESDT, core.MetaESDT,
		core.DynamicNFTESDT, core.DynamicSFTESDT, core.DynamicMetaESDT} {
		if len(family) > longest {
			longest = len(family)
		}
	}
	return longest
}

// newDRWARegistrationIngress creates the registration ingress of a metachain
// node from the node's admitted profile: the domain of the deployment
// identity, the enforcement epoch, the record limits and bounds and the two
// role names of the initial-programme limits, and the native family flags.
// Without the input of drwaRegistrationIngressInputs there is no ingress.
func (pcf *processComponentsFactory) newDRWARegistrationIngress() (*drwa.RegistrationIngress, error) {
	if !pcf.isDRWADeployment() || pcf.drwaRegistrationIngressInputs == nil {
		return nil, nil
	}
	limits := pcf.drwaInitialProgrammeStartup.Limits
	budget, err := pcf.drwaBudgetLimits(pcf.state.AccountsAdapter())
	if err != nil {
		return nil, err
	}
	// The certificates of a call are its third argument (owner decision 59).
	certificates, err := drwa.NewRegistrationCertificateFrame(pcf.coreData.InternalMarshalizer(), pcf.coreData.Hasher(), limits.RecordBytes)
	if err != nil {
		return nil, err
	}
	return drwa.NewRegistrationIngress(drwa.ArgsRegistrationIngress{
		Marshaller:  pcf.coreData.InternalMarshalizer(),
		Hasher:      pcf.coreData.Hasher(),
		RecordBytes: limits.RecordBytes,
		Domain:      pcf.drwaDomain,
		EnableEpoch: pcf.drwaConfigurationCandidate.EnforcementEpoch(),
		Limits:      budget,
		FieldBytes:  limits.FieldBytes, RoleBytes: limits.RoleBytes, FamilyBytes: drwaFamilyNameBytes(), MaxMembers: limits.Members,
		MaxValidity:   pcf.drwaRegistrationIngressInputs.maxValidity,
		AdmissionRole: limits.AdmissionRole, IndependentRole: limits.IndependentRole,
		Certificates: certificates,
		Supports:     pcf.drwaFamilySupported,
		IntentGas:    pcf.drwaRegistrationIngressInputs.intentGas,
	})
}

type registrationIngressOperations interface {
	WithdrawalOperation(uint64, uint64) (drwa.LeaseOperation, error)
	IntentCancellationOperation(uint64, uint64) (drwa.LeaseOperation, error)
	EnrolmentOperation(uint64) (drwa.LeaseOperation, error)
	AdmissionOperation(uint64, uint64) (drwa.LeaseOperation, error)
}

// installDRWARegistrationIngress gives the classification owner the ingress,
// when this node has one. Construct the priced lease operations before
// publishing the ingress; a constructor refusal cannot leave partial state.
func (pcf *processComponentsFactory) installDRWARegistrationIngress(classification *drwa.MetaClassification,
	constructors ...func(*drwa.RegistrationIngress) registrationIngressOperations) error {
	ingress, err := pcf.newDRWARegistrationIngress()
	if err != nil || ingress == nil || classification == nil {
		return err
	}
	var builder registrationIngressOperations = ingress
	if len(constructors) != 0 {
		builder = constructors[0](ingress)
	}
	type lease struct {
		name      string
		operation drwa.LeaseOperation
	}
	operations := make([]lease, 0, 4)
	inputs := pcf.drwaRegistrationIngressInputs
	if inputs.withdrawGas != 0 {
		// The admission withdrawal (SP2-31) as a lease-bound operation.
		withdrawal, withdrawalErr := builder.WithdrawalOperation(inputs.withdrawGas, inputs.maxValidity)
		if withdrawalErr != nil {
			return withdrawalErr
		}
		operations = append(operations, lease{drwa.AdmissionWithdrawalFunctionName, withdrawal})
	}
	if inputs.cancelGas != 0 {
		// The cancellation of an unused Bootstrap Intent (Part A L2179-2191).
		cancellation, cancellationErr := builder.IntentCancellationOperation(inputs.cancelGas, inputs.maxValidity)
		if cancellationErr != nil {
			return cancellationErr
		}
		operations = append(operations, lease{drwa.IntentCancellationFunctionName, cancellation})
	}
	if inputs.enrolGas != 0 {
		// The enrolment of a programme scope's two authority sets from the
		// appointment genesis committed, with the constitution's
		// scope-appointment row called (SP2-38; owner decisions 98 (a) and
		// 114 item 3; EXPERIMENTAL, initial synthetic qualification only).
		enrolment, enrolmentErr := builder.EnrolmentOperation(inputs.enrolGas)
		if enrolmentErr != nil {
			return enrolmentErr
		}
		operations = append(operations, lease{drwa.ProgrammeEnrolmentFunctionName, enrolment})
	}
	if inputs.admitGas != 0 {
		// An issuer's admission decision on the experimental row of owner
		// decision 114 item 4 (SP2-38; EXPERIMENTAL, initial synthetic
		// qualification only).
		admission, admissionErr := builder.AdmissionOperation(inputs.admitGas, inputs.maxValidity)
		if admissionErr != nil {
			return admissionErr
		}
		operations = append(operations, lease{drwa.AdmissionDecisionFunctionName, admission})
	}
	if err = classification.SetRegistrationIngress(ingress); err != nil {
		return err
	}
	pcf.drwaRegistrationIngress = ingress
	for _, operation := range operations {
		if err = classification.SetLeaseOperation(operation.name, operation.operation); err != nil {
			return err
		}
	}
	return nil
}

// DRWARegistrationIngress returns the registration ingress installed on this
// metachain node, or nil when it has none (the switch above). The row that
// installs the bootstrap family's owner on the convergence host gives the
// ingress that host (RegistrationIngress.SetConvergenceHost).
func (pcf *processComponentsFactory) DRWARegistrationIngress() *drwa.RegistrationIngress {
	return pcf.drwaRegistrationIngress
}

// installDRWAProgrammeAuthorityInstallation gives the node's driver operations
// the owner that installs a registered token's programme authority sets
// before activation (Part A L2347-2351). It exists under the same switch as
// the ingress, and only with a price for the installation.
func (pcf *processComponentsFactory) installDRWAProgrammeAuthorityInstallation(finality process.DRWAFinalityImportHandler) error {
	owners, isMeta := finality.(*drwaMetaFinalityImport)
	inputs := pcf.drwaRegistrationIngressInputs
	if !pcf.isDRWADeployment() || !isMeta || owners == nil || owners.registrationDrivers == nil || inputs == nil || inputs.installGas == 0 {
		return nil
	}
	if check.IfNil(pcf.drwaMetaHeaderTime.source) {
		return drwa.ErrProgrammeAuthorityInstallation
	}
	limits := pcf.drwaInitialProgrammeStartup.Limits
	budget, err := pcf.drwaBudgetLimits(pcf.state.AccountsAdapter())
	if err != nil {
		return err
	}
	installation, err := drwa.NewProgrammeAuthorityInstallation(drwa.ArgsProgrammeAuthorityInstallation{
		Accounts: pcf.state.AccountsAdapter(), Marshaller: pcf.coreData.InternalMarshalizer(), Hasher: pcf.coreData.Hasher(),
		Time: pcf.drwaMetaHeaderTime.source, Domain: pcf.drwaDomain,
		Limits:      budget,
		RecordBytes: limits.RecordBytes, FieldBytes: limits.FieldBytes, RoleBytes: limits.RoleBytes, MaxMembers: limits.Members,
		MaxValidity: inputs.maxValidity, Gas: inputs.installGas})
	if err != nil {
		return err
	}
	return owners.registrationDrivers.SetInstallation(installation)
}

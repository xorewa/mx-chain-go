package processing

import (
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm/systemSmartContracts"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// newDRWARegistrationEffects creates the metachain node's half of the
// acknowledged registration (SP2-38; owner decision of 27 November 2026 for
// SP2-22): the record of what a registration's creator produced besides the
// registry delta, and the reading of each shard's acknowledgement of the
// member through the funding record. The gas of a delta is the funding
// owner's, priced from the native gas schedule; where no funding owner names
// it there is none, and a registration is refused.
func (pcf *processComponentsFactory) newDRWARegistrationEffects(
	accounts state.AccountsAdapter,
	block drwa.ConvergenceBlockSource,
	funding *drwa.CarrierFunding,
	evidence *drwa.ConvergenceHost,
) (*drwa.RegistrationEffectsOwner, error) {
	limits := pcf.drwaInitialProgrammeStartup.Limits
	budget, err := pcf.drwaBudgetLimits(accounts)
	if err != nil {
		return nil, err
	}
	return drwa.NewRegistrationEffectsOwner(drwa.ArgsRegistrationEffects{
		Accounts:          accounts,
		Marshaller:        pcf.coreData.InternalMarshalizer(),
		Hasher:            pcf.coreData.Hasher(),
		Block:             block,
		Funding:           funding,
		Gas:               func() uint64 { return 0 },
		Shards:            pcf.bootstrapComponents.ShardCoordinator().NumberOfShards(),
		Limits:            budget,
		RecordBytes:       limits.RecordBytes,
		Evidence:          evidence,
		CanonicalRequired: true,
	})
}

// DRWARegistrationEffects returns the metachain node's half of the
// acknowledged registration.
func (m *drwaMetaFinalityImport) DRWARegistrationEffects() *drwa.RegistrationEffectsOwner {
	return m.registrationEffects
}

// installDRWARegistrationOwners gives every registration candidate of this
// metachain node its funding owner, its effects owner and the driver
// operations, and registers the reader of the admin legs' native answers
// (DEFECTS 67): the legs the drivers open and redrive are native
// asynchronous calls, so each answer returns as a callback, which the admin
// effects take without an outcome (owner decision 29.1 A) and with only its
// answer work used. Both are built over
// the same account store as the classification owner. A node that is not an
// admitted DRWA deployment has neither owner and nothing is installed. This
// does not open the registration ingress.
func installDRWARegistrationOwners(classification *drwa.MetaClassification, finality process.DRWAFinalityImportHandler) error {
	owners, isMeta := finality.(*drwaMetaFinalityImport)
	if classification == nil || !isMeta || owners == nil {
		return nil
	}
	if err := classification.SetCarrierOutcome(drwa.AdminEffectFunctionName, owners.adminEffects.Answer); err != nil {
		return err
	}
	if err := classification.SetRegistrationCarrierFunding(owners.funding); err != nil {
		return err
	}
	if err := classification.SetRegistrationEffects(owners.registrationEffects); err != nil {
		return err
	}
	if err := classification.SetRegistrationOpenEffects(owners.openEffects); err != nil {
		return err
	}
	return classification.SetRegistrationDrivers(owners.registrationDrivers)
}

// bindDRWANativeMetaInitialPlane attaches the original classified metachain
// owner after the registration, activation and setup operations have been
// installed but before native block execution. There is never a
// genesis-only fallback. A missing history owner is this node's
// construction, not a fact of the chain: every use of it is node-local
// (nativeHistoryUnbound) and the node stops; a classified persisted
// metachain aborts startup instead (newPersistedNativeAcceptedHistory,
// persistedGenesisChain). Only a refusal of committed content is public.
func (pcf *processComponentsFactory) bindDRWANativeMetaInitialPlane(classification *drwa.MetaClassification, finality process.DRWAFinalityImportHandler) error {
	// Every classified native metachain gets an explicit gate, even if its
	// ingress is presently absent. Ordinary nodes have no classifier.
	if classification == nil {
		return nil
	}
	var nativePlane *drwa.FinalityImport
	if owners, ok := finality.(*drwaMetaFinalityImport); ok && owners != nil {
		nativePlane = owners.FinalityImport
	}
	return classification.BindNativeMetaInitialPlane(nativePlane)
}

// newDRWARegistrationDrivers creates the metachain node's driver operations of
// a registration (SP2-38): opening a registered token's readiness, presenting
// evidence of an applied protected leg, and sending a leg or a member again.
// The family of a token is read from the ESDT system contract's own record in
// the node's account store.
func (pcf *processComponentsFactory) newDRWARegistrationDrivers(
	accounts state.AccountsAdapter,
	members *drwa.RegistrationEffectsOwner,
	readiness *drwa.BurnForAllReadiness,
	effects *drwa.AdminEffects,
) (*drwa.RegistrationDrivers, error) {
	families, err := systemSmartContracts.NewDRWABurnRoleReader(accounts, pcf.coreData.InternalMarshalizer())
	if err != nil {
		return nil, err
	}
	return drwa.NewRegistrationDrivers(drwa.ArgsRegistrationDrivers{Members: members, Readiness: readiness, Effects: effects, Families: families})
}

// installDRWAMetachainCarrierNames makes the carrier functions known to the
// metachain node's result processing (SP2-38): without their names in the
// built-in container the baseline's processor drops every carrier leg the
// metachain produces as informative only. On a node without DRWA nothing is
// added.
func (pcf *processComponentsFactory) installDRWAMetachainCarrierNames(builtIns vmcommon.BuiltInFunctionContainer) error {
	if !pcf.isDRWADeployment() {
		return nil
	}
	return drwa.InstallMetachainCarrierNames(builtIns)
}

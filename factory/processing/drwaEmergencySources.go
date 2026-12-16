package processing

import (
	"github.com/multiversx/mx-chain-core-go/core/check"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/process/drwa"
)

// DRWAEmergencyNativeSources is the OP09/19 provisioning boundary. The source
// supplies the canonical head class on both meta and shards, including the
// persisted profile, independently scoped authority and replica verifier.
// Its metachain caller must authenticate the actual native sender and proof,
// reserve the first head's full funding before committing the transition, and
// use the same head and funding owners supplied here. A test fixture is not a
// production source. Nil leaves the class and caller unregistered.
type DRWAEmergencyNativeSources interface {
	EmergencyHead(*config.DRWAInitialProgrammeStartup, drwa.ArgsEmergencyHeadOwner) (*drwa.EmergencyHeadOwner, error)
	EmergencyShardCarrier(*drwa.EmergencyHeadOwner) (vmcommon.BuiltinFunction, error)
	EmergencyNativeCaller(*drwa.EmergencyHeadOwner, *drwa.SetupOperations, *drwa.CarrierFunding) (DRWAEmergencyNativeRoutes, error)
	IsInterfaceNil() bool
}

// DRWAEmergencyFirstHeadProvisioner is supplied by an appointed native source
// that admits the separate SETUP first-head phase (Part A §4.11, Q12/Q12.1).
// A source offering this phase must provide its authenticated CEB/entitlement
// reader; nil refuses route installation. Nil DRWAEmergencyNativeSources
// continues to leave the complete emergency class and route unregistered.
type DRWAEmergencyFirstHeadProvisioner interface {
	EmergencyFirstHeadSource() drwa.SetupEmergencyFirstHeadSource
}

// The source selects the authenticated direct operation and the two halves
// of the existing emergency carrier. Nothing is registered from a zero value.
type DRWAEmergencyNativeRoutes struct {
	Function       string
	Driver         drwa.DriverOperation
	Outcome        drwa.CarrierOutcomeReader
	FirstHeadPrice drwa.CarrierPrice
}

func (pcf *processComponentsFactory) buildDRWAEmergencyHead() error {
	if check.IfNil(pcf.drwaEmergencySources) {
		return nil
	}
	if !pcf.isDRWADeployment() {
		return drwa.ErrEmergencyHead
	}
	if pcf.drwaEmergencyHeadOwner != nil {
		if pcf.drwaEmergencyHeadOwner.MatchesNativeFactoryIdentity(pcf.state.AccountsAdapter(),
			pcf.coreData.InternalMarshalizer(), pcf.coreData.Hasher(), pcf.bootstrapComponents.ShardCoordinator(),
			pcf.drwaInitialProgrammeStartup.Limits.RecordBytes) {
			return nil
		}
		return drwa.ErrEmergencyHead
	}
	owner, err := pcf.drwaEmergencySources.EmergencyHead(pcf.drwaInitialProgrammeStartup.Clone(), drwa.ArgsEmergencyHeadOwner{
		Accounts:    pcf.state.AccountsAdapter(),
		Marshaller:  pcf.coreData.InternalMarshalizer(),
		Hasher:      pcf.coreData.Hasher(),
		Coordinator: pcf.bootstrapComponents.ShardCoordinator(),
		RecordBytes: pcf.drwaInitialProgrammeStartup.Limits.RecordBytes,
	})
	if err != nil || owner == nil || !owner.MatchesNativeFactoryIdentity(pcf.state.AccountsAdapter(),
		pcf.coreData.InternalMarshalizer(), pcf.coreData.Hasher(), pcf.bootstrapComponents.ShardCoordinator(),
		pcf.drwaInitialProgrammeStartup.Limits.RecordBytes) {
		return drwa.ErrEmergencyHead
	}
	if err = owner.RequireNativeFirstHeadAdmission(); err != nil {
		return err
	}
	pcf.drwaEmergencyHeadOwner = owner
	return nil
}

func (pcf *processComponentsFactory) installDRWAEmergencyCaller(classification *drwa.MetaClassification,
	setup *drwa.SetupOperations, funding *drwa.CarrierFunding) error {
	if check.IfNil(pcf.drwaEmergencySources) {
		return nil
	}
	if classification == nil || setup == nil || funding == nil || pcf.drwaEmergencyHeadOwner == nil {
		return drwa.ErrEmergencyHead
	}
	routes, err := pcf.drwaEmergencySources.EmergencyNativeCaller(pcf.drwaEmergencyHeadOwner, setup, funding)
	if err != nil || routes.Driver == nil || routes.Outcome == nil || routes.Function == "" ||
		routes.Function == drwa.EmergencyHeadCarrierFunction {
		return drwa.ErrEmergencyHead
	}
	activePrice, err := funding.CurrentPrice(drwa.EmergencyHeadCarrierClass)
	if err != nil || activePrice != routes.FirstHeadPrice {
		return drwa.ErrCarrierFunding
	}
	if provisioner, ok := pcf.drwaEmergencySources.(DRWAEmergencyFirstHeadProvisioner); ok {
		first := provisioner.EmergencyFirstHeadSource()
		if check.IfNil(first) {
			return drwa.ErrEmergencyHead
		}
		if err := pcf.drwaEmergencyHeadOwner.BindFirstHeadSource(first); err != nil {
			return err
		}
	}
	if err = classification.SetDriverOperation(routes.Function, routes.Driver); err != nil {
		return err
	}
	return classification.SetConditionalEmergencyCarrierOutcome(routes.Outcome)
}

func (pcf *processComponentsFactory) installDRWAEmergencyShardCarrier(builtIns vmcommon.BuiltInFunctionContainer) error {
	if check.IfNil(pcf.drwaEmergencySources) {
		return nil
	}
	if err := pcf.buildDRWAEmergencyHead(); err != nil {
		return err
	}
	carrier, err := pcf.drwaEmergencySources.EmergencyShardCarrier(pcf.drwaEmergencyHeadOwner)
	if err != nil || check.IfNil(carrier) || check.IfNil(builtIns) {
		return drwa.ErrEmergencyHead
	}
	return builtIns.Add(drwa.EmergencyHeadCarrierFunction, carrier)
}

func (pcf *processComponentsFactory) installDRWAEmergencyMetachainCarrierName(builtIns vmcommon.BuiltInFunctionContainer) error {
	if check.IfNil(pcf.drwaEmergencySources) {
		return nil
	}
	if err := pcf.buildDRWAEmergencyHead(); err != nil {
		return err
	}
	return drwa.InstallEmergencyMetachainCarrierName(builtIns)
}

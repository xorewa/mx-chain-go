package processing

import (
	"reflect"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"

	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/state"
)

// installDRWALifecycleSeal creates the lifecycle seal owner of an execution
// shard on a DRWA deployment: its protected call is added to the processing
// built-in container only, and it becomes the seal check of the destination
// of protected admin legs, whichever binding source is installed there later.
// installDRWAShardRegistry calls it with the destination it has just
// installed. On any other node nothing is created.
func (pcf *processComponentsFactory) installDRWALifecycleSeal(
	accounts state.AccountsAdapter,
	builtIns vmcommon.BuiltInFunctionContainer,
	adminEffects *drwa.AdminEffectFunction,
) (*drwa.LifecycleSeal, error) {
	if !pcf.isDRWADeployment() {
		return nil, nil
	}

	coordinator := pcf.bootstrapComponents.ShardCoordinator()
	dependencies, err := pcf.newDRWALocalDependencyGate(accounts)
	if err != nil {
		return nil, err
	}
	seal, err := drwa.NewLifecycleSeal(drwa.ArgsLifecycleSeal{
		Accounts:     accounts,
		Marshaller:   pcf.coreData.InternalMarshalizer(),
		Hasher:       pcf.coreData.Hasher(),
		Shard:        coordinator.SelfId(),
		Shards:       coordinator.NumberOfShards(),
		RecordBytes:  pcf.drwaInitialProgrammeStartup.Limits.RecordBytes,
		Dependencies: dependencies,
	})
	if err != nil {
		return nil, err
	}
	if inputs := pcf.drwaActivationInputs; inputs != nil && inputs.synthetic && inputs.gas != 0 {
		seal.RequireOpenControlEvidence()
	}
	err = adminEffects.SetSealGate(seal)
	if err != nil {
		return nil, err
	}
	err = builtIns.Add(drwa.LifecycleSealFunctionName, seal.Function())
	if err != nil {
		return nil, err
	}
	// The same shard owns the replicated bootstrap state of a registered
	// token (SP2-38), over the same dependency gate: one gate per node.
	err = pcf.installDRWABootstrapState(accounts, builtIns, adminEffects, dependencies)
	if err != nil {
		return nil, err
	}

	return seal, nil
}

// installDRWABootstrapState adds the protected call DRWABootstrapState to the
// processing built-in container of an execution shard on a DRWA deployment.
// Its applied-leg reader is the shard's admin-effect destination; the native
// token-type item is required exactly while the native ESDTSetTokenType
// function is active, as that destination requires it. The bounds of the
// authority bodies the call carries are those of the node's admitted
// initial-programme limits; none has a default. Limits that carry no such
// bound (a validated limit set always does) give no call: the shard then
// refuses every bootstrap state and acknowledges none.
func (pcf *processComponentsFactory) installDRWABootstrapState(
	accounts state.AccountsAdapter,
	builtIns vmcommon.BuiltInFunctionContainer,
	adminEffects *drwa.AdminEffectFunction,
	dependencies *drwa.LocalDependencyGate,
) error {
	limits := pcf.drwaInitialProgrammeStartup.Limits
	if limits.FieldBytes == 0 && limits.RoleBytes == 0 && limits.Members == 0 {
		return nil
	}
	coordinator := pcf.bootstrapComponents.ShardCoordinator()
	owner, err := drwa.NewBootstrapState(drwa.ArgsBootstrapState{
		Accounts:     accounts,
		Marshaller:   pcf.coreData.InternalMarshalizer(),
		Hasher:       pcf.coreData.Hasher(),
		Shard:        coordinator.SelfId(),
		Shards:       coordinator.NumberOfShards(),
		RecordBytes:  limits.RecordBytes,
		FieldBytes:   limits.FieldBytes,
		RoleBytes:    limits.RoleBytes,
		MaxMembers:   limits.Members,
		Dependencies: dependencies,
		Applied:      adminEffects,
		TypeRequired: func() bool {
			native, getErr := builtIns.Get(core.ESDTSetTokenType)
			return getErr == nil && native.IsActive()
		},
	})
	if err != nil {
		return err
	}
	if err = builtIns.Add(drwa.BootstrapStateFunctionName, owner.Function()); err != nil {
		return err
	}
	// The activation of a token follows its bootstrap state on the same
	// shard and stores through the same gate: the two calls exist together.
	activation, err := drwa.NewActivationState(drwa.ArgsActivationState{
		Accounts:     accounts,
		Marshaller:   pcf.coreData.InternalMarshalizer(),
		Hasher:       pcf.coreData.Hasher(),
		Shard:        coordinator.SelfId(),
		Shards:       coordinator.NumberOfShards(),
		RecordBytes:  limits.RecordBytes,
		Dependencies: dependencies,
	})
	if err != nil {
		return err
	}
	return builtIns.Add(drwa.ActivationStateFunctionName, activation.Function())
}

// installDRWALifecycleSealOrigin creates the metachain node's owner of the
// setup seal's replication over the node's funding owner, and installs it as
// the owner of the setup family on the node's convergence host. Replication
// has no caller until the row that owns the setup ingress calls it (SP2-38).
func (pcf *processComponentsFactory) installDRWALifecycleSealOrigin(
	accounts state.AccountsAdapter,
	host *drwa.ConvergenceHost,
	funding *drwa.CarrierFunding,
) (*drwa.LifecycleSealOrigin, *drwaBootstrapReadinessBinding, error) {
	dependencies, err := pcf.newDRWALocalDependencyGate(accounts)
	if err != nil {
		return nil, nil, err
	}
	seal, err := drwa.NewLifecycleSealOrigin(drwa.ArgsLifecycleSealOrigin{
		Accounts:     accounts,
		Marshaller:   pcf.coreData.InternalMarshalizer(),
		Hasher:       pcf.coreData.Hasher(),
		Funding:      funding,
		Shards:       pcf.bootstrapComponents.ShardCoordinator().NumberOfShards(),
		RecordBytes:  pcf.drwaInitialProgrammeStartup.Limits.RecordBytes,
		Dependencies: dependencies,
	})
	if err != nil {
		return nil, nil, err
	}
	err = host.SetFamilyOwner(drwa.ConvergenceFamilySetup, seal)
	if err != nil {
		return nil, nil, err
	}
	// The same node owns the bootstrap readiness family (SP2-38): the phase
	// that precedes the setup phases of a token. A failure refuses the node.
	bootstrap, err := pcf.installDRWABootstrapReadinessOrigin(accounts, host)
	if err != nil {
		return nil, nil, err
	}
	// These slots borrow this node's current-CEB gate and native system-account
	// boundary. A missing producer record is a denial. Root and retirement
	// remain unavailable until their selected native producers are installed.
	newOwner := func(family string) (*drwa.NativeConvergenceRecordOwner, error) {
		return drwa.NewNativeConvergenceRecordOwner(family, dependencies, pcf.bootstrapComponents.ShardCoordinator().NumberOfShards())
	}
	ceb, err := newOwner(drwa.ConvergenceFamilyCEB)
	if err != nil {
		return nil, nil, err
	}
	if err = host.SetFamilyOwner(drwa.ConvergenceFamilyCEB, ceb); err != nil {
		return nil, nil, err
	}
	continuation, err := newOwner(drwa.ConvergenceFamilyContinuation)
	if err != nil {
		return nil, nil, err
	}
	if err = host.SetFamilyOwner(drwa.ConvergenceFamilyContinuation, continuation); err != nil {
		return nil, nil, err
	}
	recoveryCEB, err := newOwner(drwa.ConvergenceFamilyRecoveryCEB)
	if err != nil {
		return nil, nil, err
	}
	if err = host.SetFamilyOwner(drwa.ConvergenceFamilyRecoveryCEB, recoveryCEB); err != nil {
		return nil, nil, err
	}
	rebind, err := newOwner(drwa.ConvergenceFamilyRebindFence)
	if err != nil {
		return nil, nil, err
	}
	if err = host.SetFamilyOwner(drwa.ConvergenceFamilyRebindFence, rebind); err != nil {
		return nil, nil, err
	}
	root, err := newOwner(drwa.ConvergenceFamilyRoot)
	if err != nil {
		return nil, nil, err
	}
	if pcf.drwaConvergenceRootWriter != nil {
		if err = root.BindAuthenticatedRootWriter(pcf.drwaConvergenceRootWriter); err != nil {
			return nil, nil, err
		}
	}
	if err = host.SetFamilyOwner(drwa.ConvergenceFamilyRoot, root); err != nil {
		return nil, nil, err
	}
	retirement, err := newOwner(drwa.ConvergenceFamilyRetirement)
	if err != nil {
		return nil, nil, err
	}
	if pcf.drwaConvergenceRetirementReader != nil {
		if err = retirement.BindTerminalRetirementReader(pcf.drwaConvergenceRetirementReader); err != nil {
			return nil, nil, err
		}
	}
	if err = host.SetFamilyOwner(drwa.ConvergenceFamilyRetirement, retirement); err != nil {
		return nil, nil, err
	}

	return seal, bootstrap, nil
}

// drwaBootstrapReadinessBinding retains the exact family source and native
// construction inputs from the finality owner. It isn't a public accessor.
type drwaBootstrapReadinessBinding struct {
	owner *drwa.BootstrapReadinessOrigin
	host  *drwa.ConvergenceHost
	args  drwa.ArgsBootstrapReadinessOrigin
}

// matches compares the actual native construction, not a substitute family
// owner or a configuration label. No state is read.
func (b *drwaBootstrapReadinessBinding) matches(host *drwa.ConvergenceHost, expected drwa.ArgsBootstrapReadinessOrigin) bool {
	if b == nil || b.owner == nil || b.host != host {
		return false
	}
	actual := b.args
	return actual.Accounts == expected.Accounts && actual.Shards == expected.Shards &&
		actual.RecordBytes == expected.RecordBytes && actual.FieldBytes == expected.FieldBytes &&
		actual.RoleBytes == expected.RoleBytes && actual.MaxMembers == expected.MaxMembers &&
		reflect.ValueOf(actual.Marshaller).Comparable() && reflect.ValueOf(actual.Hasher).Comparable() &&
		actual.Marshaller == expected.Marshaller && actual.Hasher == expected.Hasher
}

func (pcf *processComponentsFactory) bootstrapReadinessArgs(accounts state.AccountsAdapter) drwa.ArgsBootstrapReadinessOrigin {
	limits := pcf.drwaInitialProgrammeStartup.Limits
	return drwa.ArgsBootstrapReadinessOrigin{
		Accounts:    accounts,
		Marshaller:  pcf.coreData.InternalMarshalizer(),
		Hasher:      pcf.coreData.Hasher(),
		RecordBytes: limits.RecordBytes,
		FieldBytes:  limits.FieldBytes,
		RoleBytes:   limits.RoleBytes,
		MaxMembers:  limits.Members,
		Shards:      pcf.bootstrapComponents.ShardCoordinator().NumberOfShards(),
	}
}

// installDRWABootstrapReadinessOrigin creates the metachain node's owner of
// the bootstrap readiness family and installs it on the node's convergence
// host. The bounds of the authority bodies an intent carries are those of the
// node's admitted initial-programme limits; none has a default. Limits that
// carry no such bound (a validated limit set always does,
// DRWAInitialProgrammeLimits.Validate) give no owner: the family then has
// none, and the host refuses every phase of it.
func (pcf *processComponentsFactory) installDRWABootstrapReadinessOrigin(accounts state.AccountsAdapter, host *drwa.ConvergenceHost) (*drwaBootstrapReadinessBinding, error) {
	limits := pcf.drwaInitialProgrammeStartup.Limits
	if limits.FieldBytes == 0 && limits.RoleBytes == 0 && limits.Members == 0 {
		return nil, nil
	}
	args := pcf.bootstrapReadinessArgs(accounts)
	origin, err := drwa.NewBootstrapReadinessOrigin(args)
	if err != nil {
		return nil, err
	}
	if err = host.SetFamilyOwner(drwa.ConvergenceFamilyBootstrap, origin); err != nil {
		return nil, err
	}
	return &drwaBootstrapReadinessBinding{owner: origin, host: host, args: args}, nil
}

// drwaLocalDependencyGateOf returns the local dependency gate of the shard
// node whose processing built-ins these are, for the row that installs the
// CEB decoder; nil when the node has no seal call. On the metachain the gate
// is the seal origin's (LifecycleSealOrigin.Dependencies).
func drwaLocalDependencyGateOf(builtIns vmcommon.BuiltInFunctionContainer) *drwa.LocalDependencyGate {
	installed, err := builtIns.Get(drwa.LifecycleSealFunctionName)
	if err != nil {
		return nil
	}
	seal := drwa.LifecycleSealOf(installed)
	if seal == nil {
		return nil
	}
	return seal.Dependencies()
}

// newDRWALocalDependencyGate creates the node's local dependency gate over
// the node's account store, with the one CEB decoder installed (SP2-38: the
// experimental format drwa.CEBFormatTag). A CEB of another form is refused by
// the gate, and with it every acknowledgement and phase that depends on it.
func (pcf *processComponentsFactory) newDRWALocalDependencyGate(accounts state.AccountsAdapter) (*drwa.LocalDependencyGate, error) {
	// The seal owners name a missing store themselves.
	if check.IfNil(accounts) {
		return nil, drwa.ErrLifecycleSeal
	}
	gate, err := drwa.NewLocalDependencyGate(drwa.ArgsLocalDependencyGate{
		Accounts:    accounts,
		Marshaller:  pcf.coreData.InternalMarshalizer(),
		Hasher:      pcf.coreData.Hasher(),
		RecordBytes: pcf.drwaInitialProgrammeStartup.Limits.RecordBytes,
	})
	if err != nil {
		return nil, err
	}
	return gate, gate.InstallCEBDecoder()
}

package processing

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/vm"
)

// SP2-38: the bootstrap path of a metachain node is completed only where it
// can run. With the registration ingress and limits that carry the bounds of
// authority bodies, the ingress gets the node's convergence host (a
// registration then creates its token's readiness phase); with the
// activation inputs, the activation entry is registered as the lease-bound
// operation of DRWAActivateProgram, over the host that binds the shards'
// readiness. From a profile alone nothing is registered: the startup path
// requires explicitly classified synthetic inputs.
func TestQualSP238ActivationEntryIsInstalledOnlyByItsSwitch(t *testing.T) {
	noop := func(drwa.LeaseOperationCall) (*vmcommon.VMOutput, error) { return nil, nil }
	owned := true
	build := func(switched bool, inputs *drwaActivationInputs) (*qualSP225Node, *drwaMetaFinalityImport) {
		node := qualSP238IngressNode(t, true)
		if switched {
			node.pcf.drwaRegistrationIngressInputs = &drwaRegistrationIngressInputs{maxValidity: 100}
			require.NoError(t, node.pcf.installDRWARegistrationIngress(node.owner))
		}
		node.pcf.drwaActivationInputs = inputs
		// The helper builds the import owner from limits without the bounds
		// of authority bodies, so its host has no bootstrap family owner; the
		// node's own installer adds it here from the bounded limits, as the
		// node's construction does when its limits carry them.
		owners := qualSP238Owners(t, node)
		limits := &node.pcf.drwaInitialProgrammeStartup.Limits
		limits.FieldBytes, limits.RoleBytes, limits.Members = 2048, 64, 8
		if owned {
			qualSP238BindBootstrapReadiness(t, node, owners)
		}
		return node, owners
	}
	full := &drwaActivationInputs{gas: 4000000, total: 4, ordinary: 2, protected: 2}

	// No registration ingress: nothing is installed.
	node, owners := build(false, full)
	require.NoError(t, node.pcf.installDRWAActivationIngress(node.owner, owners))
	require.NoError(t, node.owner.SetLeaseOperation(vm.DRWAActivationFunction, noop), "no entry was registered")

	// The ingress, no activation inputs: the phase is bound at registration,
	// no entry is registered.
	node, owners = build(true, nil)
	require.NoError(t, node.pcf.installDRWAActivationIngress(node.owner, owners))
	require.ErrorIs(t, node.pcf.DRWARegistrationIngress().SetConvergenceHost(owners.DRWAConvergenceHost()), drwa.ErrRegistrationIngress,
		"the ingress has the node's convergence host")
	require.NoError(t, node.owner.SetLeaseOperation(vm.DRWAActivationFunction, noop), "no entry was registered without its inputs")
	// A price of zero is no price.
	node, owners = build(true, &drwaActivationInputs{total: 4, ordinary: 2, protected: 2})
	require.NoError(t, node.pcf.installDRWAActivationIngress(node.owner, owners))
	require.NoError(t, node.owner.SetLeaseOperation(vm.DRWAActivationFunction, noop))

	// The ingress and the inputs: the entry is registered, once.
	node, owners = build(true, full)
	require.NoError(t, node.pcf.installDRWAActivationIngress(node.owner, owners))
	require.ErrorIs(t, node.owner.SetLeaseOperation(vm.DRWAActivationFunction, noop), drwa.ErrInvalidRegistryRegistration,
		"the node's activation entry is registered")
	require.Error(t, node.pcf.installDRWAActivationIngress(node.owner, owners), "once")
	require.NotNil(t, owners.DRWABurnBoundConvergenceHost(), "the host the entry completes on binds the shards' readiness")

	// A price without a capacity refuses the node.
	for label, inputs := range map[string]*drwaActivationInputs{
		"no total capacity":     {gas: 1, ordinary: 2, protected: 2},
		"no ordinary capacity":  {gas: 1, total: 4, protected: 2},
		"no protected capacity": {gas: 1, total: 4, ordinary: 2},
	} {
		node, owners = build(true, inputs)
		require.ErrorIs(t, node.pcf.installDRWAActivationIngress(node.owner, owners), drwa.ErrActivationIngress, label)
	}

	// A host without the bootstrap family's owner: nothing is bound and
	// nothing registered.
	owned = false
	node, owners = build(true, full)
	owned = true
	require.False(t, owners.DRWAConvergenceHost().HasFamilyOwner(drwa.ConvergenceFamilyBootstrap))
	require.NoError(t, node.pcf.installDRWAActivationIngress(node.owner, owners))
	require.NoError(t, node.owner.SetLeaseOperation(vm.DRWAActivationFunction, noop))
	require.NoError(t, node.pcf.DRWARegistrationIngress().SetConvergenceHost(owners.DRWAConvergenceHost()), "the ingress had no host")
	require.False(t, (*drwa.ConvergenceHost)(nil).HasFamilyOwner(drwa.ConvergenceFamilyBootstrap))

	// No classification owner, another kind of import owner, an ordinary node.
	node, owners = build(true, full)
	require.NoError(t, node.pcf.installDRWAActivationIngress(nil, owners))
	require.NoError(t, node.pcf.installDRWAActivationIngress(node.owner, nil))
	ordinary := qualSP238IngressNode(t, false)
	ordinary.pcf.drwaActivationInputs = full
	require.NoError(t, ordinary.pcf.installDRWAActivationIngress(ordinary.owner, owners))
}

// The same production factory path binds the actual original owner exactly
// once. This is a construction/refusal qualification, not current admission.
func TestQualSP238NativeMetaInitialPlaneFactoryBinding(t *testing.T) {
	build := func() (*qualSP225Node, *drwaMetaFinalityImport) {
		node := qualSP225MetaNode(t, true, qualSP225GenesisStoreBudget(t, 100, 1<<20, 50))
		owners := qualSP238HOwners(t, node)
		node.pcf.drwaRegistrationIngressInputs = &drwaRegistrationIngressInputs{maxValidity: 100}
		require.NoError(t, node.pcf.installDRWARegistrationIngress(node.owner))
		return node, owners
	}
	node, owners := build()
	require.NoError(t, node.pcf.bindDRWANativeMetaInitialPlane(nil, owners))
	require.NoError(t, node.pcf.bindDRWANativeMetaInitialPlane(node.owner, owners))
	require.ErrorIs(t, node.pcf.bindDRWANativeMetaInitialPlane(node.owner, owners), drwa.ErrInvalidRegistryRegistration)
	other, _ := build()
	require.ErrorIs(t, other.pcf.bindDRWANativeMetaInitialPlane(other.owner, owners), drwa.ErrInvalidRegistryRegistration)
	require.NoError(t, other.pcf.bindDRWANativeMetaInitialPlane(other.owner, nil))
	ordinary := qualSP238IngressNode(t, false)
	require.NoError(t, ordinary.pcf.bindDRWANativeMetaInitialPlane(ordinary.owner, nil))
	withoutIngress := qualSP238IngressNode(t, true)
	require.Nil(t, withoutIngress.pcf.DRWARegistrationIngress())
	require.NoError(t, withoutIngress.pcf.bindDRWANativeMetaInitialPlane(withoutIngress.owner, nil))
	require.ErrorIs(t, withoutIngress.pcf.bindDRWANativeMetaInitialPlane(withoutIngress.owner, nil), drwa.ErrInvalidRegistryRegistration)
	// The real original classifier can only be bound during native startup.
	late := qualSP238HLeaseNew(t, qualSP225GenesisStoreBudget(t, 100, 1<<20, 50))
	require.ErrorIs(t, late.node.pcf.bindDRWANativeMetaInitialPlane(late.node.owner, late.owners), drwa.ErrInvalidRegistryRegistration)
	require.ErrorIs(t, (*drwa.MetaClassification)(nil).BindNativeMetaInitialPlane(nil), drwa.ErrInvalidRegistryRegistration)
}

// Only the pinned synthetic lifecycle startup binder may assign the switch.
func TestQualSP238TheActivationSwitchIsSetOnlyByPinnedLifecycleWiring(t *testing.T) {
	assigned := regexp.MustCompile(`drwaActivationInputs\s*(=[^=]|:\s)|&drwaActivationInputs\{|drwaActivationInputs\{`)
	root := filepath.Join("..", "..")
	uses := map[string]bool{}
	assignments := map[string]bool{}
	require.NoError(t, filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			// DEFECTS 51: an entry that vanishes during the walk - another package's
			// test creates and deletes its own directories while packages run in
			// parallel - is skipped; only a not-exist error, only for a path other
			// than the root, only for an entry that is not a Go file. Every other
			// walk error stays fatal.
			if path != root && errors.Is(err, fs.ErrNotExist) && !strings.HasSuffix(path, ".go") {
				return nil
			}
			return err
		}
		if entry.IsDir() {
			if name := entry.Name(); name == ".git" || name == "testdata" || name == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		raw, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		if !strings.Contains(string(raw), "drwaActivationInputs") {
			return nil
		}
		relative, _ := filepath.Rel(root, path)
		uses[filepath.ToSlash(relative)] = true
		for _, line := range strings.Split(string(raw), "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "type drwaActivationInputs struct") {
				continue
			}
			if assigned.MatchString(line) {
				require.Equal(t, "factory/processing/drwaSyntheticLifecycle.go", filepath.ToSlash(relative), "unauthorised assignment: %s", trimmed)
				assignments[filepath.ToSlash(relative)] = true
			}
		}
		return nil
	}))
	// The declaration, readers and single authorised binder are the complete inventory.
	require.Equal(t, map[string]bool{"factory/processing/drwaSyntheticLifecycle.go": true}, assignments)
	require.Equal(t, map[string]bool{"factory/processing/drwaSyntheticLifecycle.go": true, "factory/processing/drwaActivationIngress.go": true, "factory/processing/drwaPhaseDrivers.go": true,
		"factory/processing/processComponents.go": true, "factory/processing/drwaSetup.go": true,
		"factory/processing/drwaLifecycleSeal.go": true, "factory/processing/drwaShardRegistry.go": true, "factory/processing/drwaC7Binding.go": true}, uses)
}

package processing

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	factoryMock "github.com/multiversx/mx-chain-go/factory/mock"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
)

// SP2-38: where the registration ingress is open and where it is closed.
// Closed on nodes built from a profile without classified synthetic inputs:
// (1) the ingress is installed only when the factory's unexported
// drwaRegistrationIngressInputs is set; (2) the registry delta has a price only in a gas schedule
// with a [DRWACarrierCost] section, and no schedule file of the repository has
// one (owner entry 59-A: values only in synthetic tests and the generated
// localnet configuration).

type qualSP238NoCertificates struct{}

func (*qualSP238NoCertificates) IsInterfaceNil() bool { return false }
func (*qualSP238NoCertificates) RegistrationCertificates(*vmcommon.ContractCallInput) ([]byte, []byte, []byte, error) {
	return nil, nil, nil, drwa.ErrRegistrationIngress
}

func qualSP238IngressNode(t *testing.T, deployment bool, prepared ...*state.AccountsDB) *qualSP225Node {
	t.Helper()
	var store *state.AccountsDB
	if len(prepared) == 0 {
		store = qualSP225GenesisStore(t, qualSP225Regulated)
	} else {
		store = prepared[0]
	}
	node := qualSP225MetaNode(t, deployment, store)
	if deployment {
		startup := *node.pcf.drwaInitialProgrammeStartup
		startup.Limits = config.DRWAInitialProgrammeLimits{RecordBytes: 4096, FieldBytes: 2048, RoleBytes: 64, Members: 8, AggregateBytes: 1 << 16,
			Records: 100, RetainedBytes: 1 << 20, NewRecordsPerEpoch: 10, AdmissionRole: []byte("admission role of the test"),
			IndependentRole: []byte("independent role of the test")}
		node.pcf.drwaInitialProgrammeStartup = &startup
	}
	return node
}

func TestQualSP238RegistrationIngressIsInstalledOnlyByTheSwitch(t *testing.T) {
	inputs := &drwaRegistrationIngressInputs{maxValidity: 100, intentGas: 5000000}
	other, err := drwa.NewRegistrationIngress(drwa.ArgsRegistrationIngress{Marshaller: qualSP238IngressNode(t, true).pcf.coreData.InternalMarshalizer(),
		Hasher: qualSP238IngressNode(t, true).pcf.coreData.Hasher(), RecordBytes: 4096, Domain: func() []byte { return []byte("d") },
		Limits: drwa.RegistrationResourceLimits{Records: 1, RetainedBytes: 1, NewRecordsPerEpoch: 1}, FieldBytes: 1, RoleBytes: 1, FamilyBytes: 1,
		MaxMembers: 5, MaxValidity: 1, AdmissionRole: []byte("a"), IndependentRole: []byte("i"), Certificates: &qualSP238NoCertificates{},
		Supports: func([]byte) bool { return false }})
	require.NoError(t, err)

	// A node from its profile: no ingress, and the classification owner has none.
	profile := qualSP238IngressNode(t, true)
	require.Nil(t, profile.pcf.drwaRegistrationIngressInputs, "no classified synthetic inputs")
	ingress, err := profile.pcf.newDRWARegistrationIngress()
	require.NoError(t, err)
	require.Nil(t, ingress)
	require.NoError(t, profile.pcf.installDRWARegistrationIngress(profile.owner))
	require.NoError(t, profile.owner.SetRegistrationIngress(other), "the owner had no ingress: the first one is taken")
	require.Nil(t, profile.pcf.DRWARegistrationIngress())

	// With the switch: the ingress is built from the profile and installed once.
	switched := qualSP238IngressNode(t, true)
	switched.pcf.drwaRegistrationIngressInputs = inputs
	ingress, err = switched.pcf.newDRWARegistrationIngress()
	require.NoError(t, err)
	require.NotNil(t, ingress)
	require.NoError(t, switched.pcf.installDRWARegistrationIngress(switched.owner))
	require.ErrorIs(t, switched.owner.SetRegistrationIngress(other), drwa.ErrInvalidRegistryRegistration, "the owner has the node's ingress")
	require.NotNil(t, switched.pcf.DRWARegistrationIngress(), "the installed ingress is reachable for the convergence host's installer")
	// Without a price no withdrawal operation is registered; with one it is,
	// once, under its experimental name.
	noop := func(drwa.LeaseOperationCall) (*vmcommon.VMOutput, error) { return nil, nil }
	require.NoError(t, switched.owner.SetLeaseOperation(drwa.AdmissionWithdrawalFunctionName, noop), "none was registered without a price")
	priced := qualSP238IngressNode(t, true)
	priced.pcf.drwaRegistrationIngressInputs = &drwaRegistrationIngressInputs{maxValidity: 100, withdrawGas: 4000000}
	require.NoError(t, priced.pcf.installDRWARegistrationIngress(priced.owner))
	require.ErrorIs(t, priced.owner.SetLeaseOperation(drwa.AdmissionWithdrawalFunctionName, noop), drwa.ErrInvalidRegistryRegistration,
		"the node's withdrawal operation is registered")
	require.Equal(t, "DRWAWithdrawAdmission", drwa.AdmissionWithdrawalFunctionName)
	// The cancellation of an unused intent likewise: only with a price.
	require.NoError(t, priced.owner.SetLeaseOperation(drwa.IntentCancellationFunctionName, noop), "none was registered without its price")
	both := qualSP238IngressNode(t, true)
	both.pcf.drwaRegistrationIngressInputs = &drwaRegistrationIngressInputs{maxValidity: 100, withdrawGas: 4000000, cancelGas: 3000000}
	require.NoError(t, both.pcf.installDRWARegistrationIngress(both.owner))
	require.ErrorIs(t, both.owner.SetLeaseOperation(drwa.AdmissionWithdrawalFunctionName, noop), drwa.ErrInvalidRegistryRegistration)
	require.ErrorIs(t, both.owner.SetLeaseOperation(drwa.IntentCancellationFunctionName, noop), drwa.ErrInvalidRegistryRegistration)
	require.Equal(t, "DRWACancelBootstrapIntent", drwa.IntentCancellationFunctionName)
	require.NoError(t, switched.pcf.installDRWARegistrationIngress(nil), "no classification owner, nothing to install")

	// The switch without a lifetime bound builds nothing usable; nor does a
	// profile without record bytes for the certificate frame.
	broken := qualSP238IngressNode(t, true)
	broken.pcf.drwaRegistrationIngressInputs = &drwaRegistrationIngressInputs{}
	_, err = broken.pcf.newDRWARegistrationIngress()
	require.ErrorIs(t, err, drwa.ErrRegistrationIngress)
	require.ErrorIs(t, broken.pcf.installDRWARegistrationIngress(broken.owner), drwa.ErrRegistrationIngress)
	unbounded := qualSP238IngressNode(t, true)
	unbounded.pcf.drwaRegistrationIngressInputs = inputs
	unbounded.pcf.drwaInitialProgrammeStartup.Limits.RecordBytes = 0
	_, err = unbounded.pcf.newDRWARegistrationIngress()
	require.ErrorIs(t, err, drwa.ErrRegistrationIngress)

	// A node that is no DRWA deployment has none even with the switch.
	ordinary := qualSP238IngressNode(t, false)
	ordinary.pcf.drwaRegistrationIngressInputs = inputs
	ingress, err = ordinary.pcf.newDRWARegistrationIngress()
	require.NoError(t, err)
	require.Nil(t, ingress)
}

// Only the pinned synthetic lifecycle startup binder may assign the switch.
func TestQualSP238TheRegistrationSwitchIsSetOnlyByPinnedLifecycleWiring(t *testing.T) {
	assigned := regexp.MustCompile(`drwaRegistrationIngressInputs\s*(=[^=]|:\s)|&drwaRegistrationIngressInputs\{|drwaRegistrationIngressInputs\{`)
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
		if !strings.Contains(string(raw), "drwaRegistrationIngressInputs") {
			return nil
		}
		relative, _ := filepath.Rel(root, path)
		uses[filepath.ToSlash(relative)] = true
		for _, line := range strings.Split(string(raw), "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "type drwaRegistrationIngressInputs struct") {
				continue
			}
			if assigned.MatchString(line) {
				require.Equal(t, "factory/processing/drwaSyntheticLifecycle.go", filepath.ToSlash(relative), "unauthorised assignment: %s", trimmed)
				assignments[filepath.ToSlash(relative)] = true
			}
		}
		return nil
	}))
	require.Equal(t, map[string]bool{"factory/processing/drwaSyntheticLifecycle.go": true}, assignments)
	require.Equal(t, map[string]bool{"factory/processing/drwaSyntheticLifecycle.go": true, "factory/processing/drwaRegistrationIngress.go": true, "factory/processing/processComponents.go": true}, uses)
}

// No schedule file of the repository prices a DRWA carrier.
func TestQualSP238NoRepositoryScheduleFilePricesACarrier(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("..", "..", "cmd", "node", "config", "gasSchedules", "*.toml"))
	require.NoError(t, err)
	require.NotEmpty(t, files)
	for _, file := range files {
		raw, readErr := os.ReadFile(file)
		require.NoError(t, readErr)
		require.NotContains(t, string(raw), "DRWACarrierCost", file)
		require.NotContains(t, string(raw), "RegistryDelta", file)
	}
}

func TestQualSP238FamilySupportFollowsTheNativeFlags(t *testing.T) {
	node := qualSP238IngressNode(t, true)
	flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub()
	node.pcf.coreData.(*factoryMock.CoreComponentsMock).EnableEpochsHandlerField = flags
	all := []string{core.FungibleESDT, core.NonFungibleESDTv2, core.SemiFungibleESDT, core.MetaESDT, core.DynamicNFTESDT, core.DynamicSFTESDT,
		core.DynamicMetaESDT}
	supported := func() (out []string) {
		for _, family := range append(all, "NotAFamily", "") {
			if node.pcf.drwaFamilySupported([]byte(family)) {
				out = append(out, family)
			}
		}
		return out
	}
	require.Empty(t, supported(), "nothing before the ESDT flag")
	flags.AddActiveFlags(common.ESDTFlag)
	require.Equal(t, []string{core.FungibleESDT, core.SemiFungibleESDT}, supported())
	flags.AddActiveFlags(common.MetaESDTSetFlag)
	require.Equal(t, []string{core.FungibleESDT, core.SemiFungibleESDT, core.MetaESDT}, supported())
	flags.AddActiveFlags(common.DynamicESDTFlag)
	require.Equal(t, all, supported())
	require.Equal(t, len(core.DynamicSFTESDT), drwaFamilyNameBytes(), "the longest native family name")
}

// The installation of programme authority sets is offered by a node's driver
// operations only under the switch and with a price for it, and needs the
// header-time source of the metachain's native execution.
func TestQualSP238AuthorityInstallationIsInstalledOnlyByTheSwitch(t *testing.T) {
	build := func(inputs *drwaRegistrationIngressInputs, bound bool) (*qualSP225Node, *drwaMetaFinalityImport) {
		node := qualSP225MetaNode(t, true, qualSP225GenesisStore(t, qualSP225Regulated))
		owners := qualSP238Owners(t, node)
		limits := &node.pcf.drwaInitialProgrammeStartup.Limits
		limits.FieldBytes, limits.RoleBytes, limits.Members = 2048, 64, 8
		node.pcf.drwaRegistrationIngressInputs = inputs
		// The node's construction bound the classification owner to the System
		// VM and thereby recorded the native execution's time source.
		require.NotNil(t, node.pcf.drwaMetaHeaderTime.source)
		if !bound {
			node.pcf.drwaMetaHeaderTime.source = nil
		}
		return node, owners
	}
	spare := func(node *qualSP225Node) *drwa.ProgrammeAuthorityInstallation {
		headers, err := drwaHeaderTimeSource(node.hook, node.user)
		require.NoError(t, err)
		owner, err := drwa.NewProgrammeAuthorityInstallation(drwa.ArgsProgrammeAuthorityInstallation{Accounts: node.user,
			Marshaller: node.pcf.coreData.InternalMarshalizer(), Hasher: node.pcf.coreData.Hasher(), Time: headers,
			Domain: func() []byte { return []byte("d") }, Limits: drwa.RegistrationResourceLimits{Records: 1, RetainedBytes: 1, NewRecordsPerEpoch: 1},
			RecordBytes: 4096, FieldBytes: 2048, RoleBytes: 64, MaxMembers: 8, MaxValidity: 1, Gas: 1})
		require.NoError(t, err)
		return owner
	}

	// From a profile, and with the switch but no price: nothing is installed.
	for label, inputs := range map[string]*drwaRegistrationIngressInputs{
		"no switch":                  nil,
		"the switch without a price": {maxValidity: 100},
	} {
		node, owners := build(inputs, true)
		require.NoError(t, node.pcf.installDRWAProgrammeAuthorityInstallation(owners), label)
		require.NoError(t, owners.registrationDrivers.SetInstallation(spare(node)), "%s: the drivers had none", label)
	}
	// With the switch and a price: installed once.
	node, owners := build(&drwaRegistrationIngressInputs{maxValidity: 100, installGas: 3000000}, true)
	require.NoError(t, node.pcf.installDRWAProgrammeAuthorityInstallation(owners))
	require.ErrorIs(t, owners.registrationDrivers.SetInstallation(spare(node)), drwa.ErrRegistrationDriver, "the drivers have the node's installation owner")
	require.ErrorIs(t, node.pcf.installDRWAProgrammeAuthorityInstallation(owners), drwa.ErrRegistrationDriver, "once")
	// Without the native execution's time source, or without a validity bound: refused.
	node, owners = build(&drwaRegistrationIngressInputs{maxValidity: 100, installGas: 3000000}, false)
	require.ErrorIs(t, node.pcf.installDRWAProgrammeAuthorityInstallation(owners), drwa.ErrProgrammeAuthorityInstallation)
	node, owners = build(&drwaRegistrationIngressInputs{installGas: 3000000}, true)
	require.ErrorIs(t, node.pcf.installDRWAProgrammeAuthorityInstallation(owners), drwa.ErrProgrammeAuthorityInstallation)
	// Another kind of import owner, and an ordinary node: nothing.
	require.NoError(t, node.pcf.installDRWAProgrammeAuthorityInstallation(nil))
	ordinary := qualSP225MetaNode(t, false, qualSP225GenesisStore(t, qualSP225Regulated))
	ordinary.pcf.drwaRegistrationIngressInputs = &drwaRegistrationIngressInputs{maxValidity: 100, installGas: 3000000}
	require.NoError(t, ordinary.pcf.installDRWAProgrammeAuthorityInstallation(owners))
	require.ErrorIs(t, owners.registrationDrivers.SetInstallation(nil), drwa.ErrRegistrationDriver)
	require.ErrorIs(t, (*drwa.RegistrationDrivers)(nil).SetInstallation(spare(node)), drwa.ErrRegistrationDriver)
}

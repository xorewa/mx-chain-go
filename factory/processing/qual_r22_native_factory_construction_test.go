package processing

import (
	"encoding/hex"
	"testing"

	factoryMock "github.com/multiversx/mx-chain-go/factory/mock"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/drwa"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
	"github.com/multiversx/mx-chain-go/vm"
	nativeBuiltins "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/multiversx/mx-chain-vm-common-go/parsers"
	"github.com/stretchr/testify/require"
)

func TestQualR22FinalityConstructionRejectsDuplicateSettlementAndWriterOwners(t *testing.T) {
	node := newF2NativeHolderPolicyFactory(t)
	owner, err := node.pcf.newDRWAFinalityImport(node.store, &processMocks.HeaderValidatorMock{},
		&processMocks.ForkDetectorStub{}, &processMocks.ForkDetectorStub{})
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	require.Nil(t, owner)
	require.Nil(t, node.pcf.drwaFinalityImport)

	for _, which := range []string{"account", "authority", "other store", "already bound plane"} {
		t.Run(which, func(t *testing.T) {
			node := newF2NativeHolderPolicyFactory(t)
			a := node.pcf.drwaHolderDecisionAdmission
			prior, err := drwa.NewHolderNativeWriter(a)
			require.NoError(t, err)
			var accounts state.AccountsAdapter = node.store
			switch which {
			case "account":
				require.NoError(t, a.SetAccount(prior))
			case "authority":
				require.NoError(t, a.SetAuthority(prior))
			case "other store":
				accounts = integrationtests.CreateInMemoryShardAccountsDB()
			case "already bound plane":
				require.NoError(t, a.SetPlane(&r22UnavailableHolderPlane{}))
			}
			before, err := node.store.RootHash()
			require.NoError(t, err)
			journal := node.store.JournalLen()
			owner, err := node.pcf.newDRWAFinalityImport(accounts, &processMocks.HeaderValidatorMock{})
			require.ErrorIs(t, err, drwa.ErrHolderDecisionAdmission)
			require.Nil(t, owner)
			require.Nil(t, node.pcf.drwaFinalityImport)
			after, err := node.store.RootHash()
			require.NoError(t, err)
			require.Equal(t, before, after)
			require.Equal(t, journal, node.store.JournalLen())
		})
	}
}

func TestQualR22DirectHolderConstructionRequiresLocalNativeDependencies(t *testing.T) {
	for _, missing := range []string{"validation source", "state", "crawler decode", "crawler absent", "DNS decode", "reserved ingress", "separate local owner"} {
		t.Run(missing, func(t *testing.T) {
			n := qualSP238SShardNode(t, true)
			pcf := n.pcf
			parser, err := parsers.NewESDTTransferParser(pcf.coreData.InternalMarshalizer())
			require.NoError(t, err)
			pcf.config.BuiltInFunctions.AutomaticCrawlerAddresses = []string{hex.EncodeToString(n.sender)}
			pcf.config.BuiltInFunctions.DNSV2Addresses = []string{hex.EncodeToString(n.another)}
			// A partially initialized native source is never used to
			// authenticate a transaction. Exercise only construction-time
			// refusal of missing dependencies, before any owner is returned.
			pcf.drwaNativeValidationSource = &nativeValidation.NativeValidationSource{}
			container := n.builtIns
			var expected error
			switch missing {
			case "validation source":
				pcf.drwaNativeValidationSource = nil
				expected = vm.ErrDRWAExecution
			case "state":
				pcf.state.(*factoryMock.StateComponentsHolderStub).AccountsAdapterCalled = func() state.AccountsAdapter { return nil }
				expected = vm.ErrDRWAExecution
			case "crawler decode":
				pcf.config.BuiltInFunctions.AutomaticCrawlerAddresses = []string{"not-an-address"}
			case "crawler absent":
				pcf.config.BuiltInFunctions.AutomaticCrawlerAddresses = nil
				expected = process.ErrNilCrawlerAllowedAddress
			case "DNS decode":
				pcf.config.BuiltInFunctions.DNSV2Addresses = []string{"not-an-address"}
			case "reserved ingress":
				container = nativeBuiltins.NewBuiltInFunctionContainer()
			case "separate local owner":
				other := qualSP238SShardNode(t, true)
				pcf.drwaHolderDecisionAdmission = other.pcf.drwaHolderDecisionAdmission
			}
			before, err := n.store.RootHash()
			require.NoError(t, err)
			journal := n.store.JournalLen()
			owner, err := pcf.newDRWANativeDirectHolderOwner(map[string]struct{}{}, n.hook, container, parser)
			require.Error(t, err, missing)
			if expected != nil {
				require.ErrorIs(t, err, expected)
			}
			require.Nil(t, owner)
			after, err := n.store.RootHash()
			require.NoError(t, err)
			require.Equal(t, before, after)
			require.Equal(t, journal, n.store.JournalLen())
		})
	}
}

func TestX50C2JU09NoOwnerInputsPreserveInstalledRefusal(t *testing.T) {
	n := qualSP238SShardNode(t, true)
	ingress, err := drwa.NativeInitialSupplyIngressOf(n.builtIns, n.pcf.drwaSetupShard)
	require.NoError(t, err)
	require.Nil(t, ingress, "the reserved original has no positive ingress owner")
	registered, err := n.builtIns.Get(drwa.NativeInitialSupplyFunctionName)
	require.NoError(t, err)
	root, err := n.store.RootHash()
	require.NoError(t, err)
	journal := n.store.JournalLen()
	_, before := registered.ProcessBuiltinFunction(nil, nil, nil)
	require.Error(t, before)

	again, err := drwa.NativeInitialSupplyIngressOf(n.builtIns, n.pcf.drwaSetupShard)
	require.NoError(t, err)
	require.Nil(t, again)
	_, after := registered.ProcessBuiltinFunction(nil, nil, nil)
	require.EqualError(t, after, before.Error())
	finalRoot, err := n.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, finalRoot)
	require.Equal(t, journal, n.store.JournalLen())
}

// The native builtin container owns each name once. A second reservation
// must not publish a new registry or replace the original native function.
func TestQualR22RegistryConstructionRefusesExistingNativeReservation(t *testing.T) {
	store := integrationtests.CreateInMemoryShardAccountsDB()
	pcf := qualSP225Factory(t, 0, true, store, store)
	container := qualSP225BuiltIns(t, pcf, store).BuiltInFunctionContainer()
	registry, err := drwa.NewShardRegistry(store, 0)
	require.NoError(t, err)
	prior := registry.DeltaFunction()
	require.NoError(t, container.Add(drwa.RegistryDeltaFunctionName, prior))
	handler, err := pcf.installDRWAShardRegistry(store, container)
	require.Error(t, err)
	require.Nil(t, handler)
	require.Nil(t, pcf.drwaShardRegistrySource)
	require.Nil(t, pcf.drwaAdminEffectDestination)
	registered, err := container.Get(drwa.RegistryDeltaFunctionName)
	require.NoError(t, err)
	require.Same(t, prior, registered)
}

// A deny-only dependency is an unavailable plane, not an authorized one.
type r22UnavailableHolderPlane struct{}

func (*r22UnavailableHolderPlane) VerifyHolderDecisionPlane([]byte, uint64) error {
	return drwa.ErrHolderDecisionAdmission
}
func (p *r22UnavailableHolderPlane) IsInterfaceNil() bool { return p == nil }

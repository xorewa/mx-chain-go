package processing

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/marshal"
	vmBuiltins "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/factory"
	"github.com/multiversx/mx-chain-go/process/drwa"
)

// The factory holder may withdraw an available marshalizer between calls;
// this is the same dependency-failure seam as TestQualF2AdminInstallationAtomic.
type r24R3SetupCore struct {
	factory.CoreComponentsHolder
	calls int
}

func (c *r24R3SetupCore) InternalMarshalizer() marshal.Marshalizer {
	c.calls++
	if c.calls >= 3 {
		return nil
	}
	return c.CoreComponentsHolder.InternalMarshalizer()
}

func TestQualR24R3SetupHolderConstructorRefusesWithdrawnProvider(t *testing.T) {
	n := qualSP238SShardNode(t, true)
	pcf := n.pcf
	oldSetup, oldAdmission := pcf.drwaSetupShard, pcf.drwaHolderDecisionAdmission
	installed, err := n.builtIns.Get(drwa.LifecycleSealFunctionName)
	require.NoError(t, err)
	dependencies := drwa.LifecycleSealOf(installed).Dependencies()
	limits := pcf.drwaInitialProgrammeStartup.Limits
	coordinator := pcf.bootstrapComponents.ShardCoordinator()
	freshSeal, err := drwa.NewLifecycleSeal(drwa.ArgsLifecycleSeal{
		Accounts: n.store, Marshaller: pcf.coreData.InternalMarshalizer(), Hasher: pcf.coreData.Hasher(),
		Shard: coordinator.SelfId(), Shards: coordinator.NumberOfShards(), RecordBytes: limits.RecordBytes,
		Dependencies: dependencies,
	})
	require.NoError(t, err)
	root, err := n.store.RootHash()
	require.NoError(t, err)
	journal := n.store.JournalLen()

	core := &r24R3SetupCore{CoreComponentsHolder: pcf.coreData}
	pcf.coreData = core
	t.Cleanup(func() { pcf.coreData = core.CoreComponentsHolder })
	disposable := vmBuiltins.NewBuiltInFunctionContainer()
	err = pcf.installDRWASetupShard(n.store, disposable, freshSeal)
	require.Error(t, err)
	require.Equal(t, 3, core.calls, "both earlier constructors received the original available marshalizer")
	require.Same(t, oldSetup, pcf.drwaSetupShard)
	require.Same(t, oldAdmission, pcf.drwaHolderDecisionAdmission)
	after, readErr := n.store.RootHash()
	require.NoError(t, readErr)
	require.Equal(t, root, after)
	require.Equal(t, journal, n.store.JournalLen())
}

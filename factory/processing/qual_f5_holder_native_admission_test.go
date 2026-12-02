package processing

import (
	"testing"

	"github.com/multiversx/mx-chain-go/process/drwa"
	vmBuiltins "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"
)

// Native F07 construction remains DRWA-only and takes the same setup and
// header owner as the processing VM. It registers no holder write entry
// without the independently admitted holder record and certificate inputs.
func TestQualF5HolderNativeAdmissionFactory(t *testing.T) {
	ordinary := qualSP238SShardNode(t, false)
	require.Nil(t, ordinary.pcf.drwaHolderDecisionAdmission)
	require.NoError(t, ordinary.pcf.bindDRWASetupShardTime(ordinary.hook, ordinary.store))
	node := qualSP238SShardNode(t, true)
	reader := node.pcf.drwaHolderDecisionAdmission
	require.NotNil(t, reader)
	require.NoError(t, node.pcf.bindDRWASetupShardTime(node.hook, node.store))

	root, err := node.store.RootHash()
	require.NoError(t, err)
	journal := node.store.JournalLen()
	ordinaryRoot, err := ordinary.store.RootHash()
	require.NoError(t, err)
	ordinaryJournal := ordinary.store.JournalLen()
	// A different account store cannot be joined to this shard's dependency
	// owner. No replacement admission reader or write entry is installed.
	sealFunction, err := node.builtIns.Get(drwa.LifecycleSealFunctionName)
	require.NoError(t, err)
	seal := drwa.LifecycleSealOf(sealFunction)
	require.NotNil(t, seal)
	otherContainer := vmBuiltins.NewBuiltInFunctionContainer()
	require.ErrorIs(t, node.pcf.installDRWASetupShard(ordinary.store, otherContainer, seal), drwa.ErrSetupShard)
	require.Same(t, reader, node.pcf.drwaHolderDecisionAdmission)
	_, err = otherContainer.Get(drwa.SetupPhaseFunctionName)
	require.Error(t, err)
	ordinaryAfter, err := ordinary.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, ordinaryRoot, ordinaryAfter)
	require.Equal(t, ordinaryJournal, ordinary.store.JournalLen())

	require.NoError(t, reader.VerifyLocalHolderEOA(node.sender))
	require.ErrorIs(t, reader.VerifyLocalHolderEOA(nil), drwa.ErrHolderDecisionAdmission)
	for _, class := range []drwa.HolderDecisionClass{drwa.HolderEligibilityDecision, drwa.HolderFinancialCrimeDecision} {
		head, commitment, err := reader.ReadLocalFinalHolderHead(class, []byte(qualSP222Fresh), node.sender)
		require.ErrorIs(t, err, drwa.ErrHolderDecisionAdmission)
		require.Empty(t, head)
		require.Empty(t, commitment)
		// An existing native EOA cannot be mistaken for an admitted holder.
		_, err = reader.Admit(drwa.HolderDecisionRequest{Class: class, Token: []byte(qualSP222Fresh), Holder: node.sender, CEBEpoch: 1})
		require.ErrorIs(t, err, drwa.ErrHolderDecisionAdmission)
		require.EqualError(t, err, "DRWA holder decision is not admitted")
	}
	for _, name := range []string{"DRWASetEligibilityDecision", "DRWASetFinancialCrimeDecision"} {
		_, err := node.builtIns.Get(name)
		require.Error(t, err)
		_, err = ordinary.builtIns.Get(name)
		require.Error(t, err)
	}
	after, err := node.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Equal(t, journal, node.store.JournalLen())
}

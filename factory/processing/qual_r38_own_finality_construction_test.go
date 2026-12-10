package processing

import (
	"testing"

	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
	"github.com/stretchr/testify/require"
)

// A failed construction must not publish a finality owner or write to either
// native account store. The fixtures use the real classified shard factory.
func TestQualR38OwnFinalityConstruction(t *testing.T) {
	for _, name := range []string{"ambiguous settlement configuration", "unsupported writer record width", "account already installed", "authority already installed", "different native account store"} {
		t.Run(name, func(t *testing.T) {
			node := newF2NativeHolderPolicyFactory(t)
			pcf := node.pcf
			store := node.store
			var detectors []process.ForkDetector
			want := drwa.ErrHolderDecisionAdmission
			switch name {
			case "ambiguous settlement configuration":
				detectors = []process.ForkDetector{nil, nil}
				want = drwa.ErrFinalityImport
			case "unsupported writer record width":
				function, err := node.builtIns.Get(drwa.LifecycleSealFunctionName)
				require.NoError(t, err)
				seal := drwa.LifecycleSealOf(function)
				require.NotNil(t, seal)
				admission, err := drwa.NewHolderDecisionAdmission(drwa.ArgsHolderDecisionAdmission{
					Accounts: node.store, Marshaller: pcf.coreData.InternalMarshalizer(),
					Hasher: pcf.coreData.Hasher(), Coordinator: pcf.bootstrapComponents.ShardCoordinator(),
					RecordBytes: 2048, Dependencies: seal.Dependencies(), Setup: pcf.drwaSetupShard,
				})
				require.NoError(t, err)
				pcf.drwaHolderDecisionAdmission = admission
			case "account already installed", "authority already installed":
				admission := pcf.drwaHolderDecisionAdmission
				writer, err := drwa.NewHolderNativeWriter(admission)
				require.NoError(t, err)
				if name == "account already installed" {
					require.NoError(t, admission.SetAccount(writer))
				} else {
					require.NoError(t, admission.SetAuthority(writer))
				}
			case "different native account store":
				store = qualSP225ShardStore(t, node.sender)
			}
			before, err := node.store.RootHash()
			require.NoError(t, err)
			journal := node.store.JournalLen()
			otherBefore, err := store.RootHash()
			require.NoError(t, err)
			otherJournal := store.JournalLen()
			owner, err := pcf.newDRWAFinalityImport(store, &processMocks.HeaderValidatorMock{}, detectors...)
			require.ErrorIs(t, err, want)
			require.Nil(t, owner)
			require.Nil(t, pcf.drwaFinalityImport)
			require.Nil(t, pcf.drwaHolderDecisionAdmission.NativeHolderPolicy())
			after, err := node.store.RootHash()
			require.NoError(t, err)
			require.Equal(t, before, after)
			require.Equal(t, journal, node.store.JournalLen())
			otherAfter, err := store.RootHash()
			require.NoError(t, err)
			require.Equal(t, otherBefore, otherAfter)
			require.Equal(t, otherJournal, store.JournalLen())
		})
	}
}

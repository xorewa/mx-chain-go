package processing

import (
	"bytes"
	encbinary "encoding/binary"
	"encoding/json"
	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/enablers"
	"github.com/multiversx/mx-chain-go/common/forking"
	factoryMock "github.com/multiversx/mx-chain-go/factory/mock"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/mainFactoryMocks"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/process/drwa/d16qualification"
	"github.com/stretchr/testify/require"
)

// Only detached aggregate/provenance data; no factory Create or state access.
func TestQualD16OrdinaryProcessingOwnerEvidence(t *testing.T) {
	record, main, binary := [32]byte{1}, [32]byte{2}, config.DRWAStartupReleaseBinary{Digest: [32]byte{3}, Bytes: 7}
	startup := &config.DRWAInitialProgrammeStartup{
		RecordDigest: record, ReleaseBinary: binary,
		SelectedConfiguration: &config.DRWAStartupConfiguration{
			RecordDigest: record, MainConfigDigest: main, ReleaseBinary: binary,
		},
	}
	pcf := &processComponentsFactory{
		drwaInitialProgrammeStartup: startup,
		flagsConfig:                 config.ContextFlagsConfig{WorkingDir: "/ordinary-fixture/validator0"},
	}
	pcf.bootstrapComponents = &mainFactoryMocks.BootstrapComponentsStub{
		ShCoordinator: &testscommon.ShardsCoordinatorMock{CurrentShard: core.MetachainShardId, NoShards: 3},
	}
	metaRoot := bytes.Repeat([]byte{2}, 32)
	// A detached typed count/minimum fixture, not an account database or real state.
	startup.Limits = config.DRWAInitialProgrammeLimits{Records: 128, RetainedBytes: 4096, NewRecordsPerEpoch: 32}
	startup.Minimum = config.DRWAMinimumGenesis{ProfileDigest: [32]byte{4}, ReleaseDigest: [32]byte{5}, MaxEverTokens: 64, RegistryProofBytes: 1024}
	plane := append([]byte("NORMAL"), make([]byte, 8)...)
	plane = append(plane, startup.Minimum.ReleaseDigest[:]...)
	budget := []byte("DRWA/BUDGET_LIMITS/experimental1")
	budget = encbinary.BigEndian.AppendUint64(budget, startup.Limits.Records)
	budget = encbinary.BigEndian.AppendUint64(budget, startup.Limits.RetainedBytes)
	budget = encbinary.BigEndian.AppendUint64(budget, startup.Limits.NewRecordsPerEpoch)
	values := map[string][]byte{
		core.ProtectedKeyPrefix + "DRWA@param@reservedManager":        drwa.ReservedManagerAddress(),
		core.ProtectedKeyPrefix + "DRWA@param@budgetLimits":           budget,
		core.ProtectedKeyPrefix + "DRWA@membershipIndex@count":        make([]byte, 8),
		core.ProtectedKeyPrefix + "DRWA@registry@count":               make([]byte, 8),
		core.ProtectedKeyPrefix + "DRWA@plane@state":                  plane,
		core.ProtectedKeyPrefix + "DRWA@profile@minimum":              startup.Minimum.ProfileDigest[:],
		core.ProtectedKeyPrefix + "DRWA@param@maxEverRegulatedTokens": encbinary.BigEndian.AppendUint64(nil, startup.Minimum.MaxEverTokens),
		core.ProtectedKeyPrefix + "DRWA@param@registryProofBytes":     encbinary.BigEndian.AppendUint64(nil, startup.Minimum.RegistryProofBytes),
	}
	user := &stateMock.UserAccountStub{Address: core.SystemAccountAddress, RetrieveValueCalled: func(key []byte) ([]byte, uint32, error) {
		return values[string(key)], 0, nil
	}}
	reads := 0
	adapter := &stateMock.AccountsStub{
		RootHashCalled: func() ([]byte, error) { return metaRoot, nil },
		GetExistingAccountCalled: func(address []byte) (vmcommon.AccountHandler, error) {
			require.Equal(t, core.SystemAccountAddress, address)
			reads++
			return user, nil
		},
	}
	pcf.state = &factoryMock.StateComponentsHolderStub{AccountsAdapterCalled: func() state.AccountsAdapter { return adapter }}
	candidate, configs, _ := qualS1OverlayCandidate(t, 12)
	epochs, err := enablers.NewEnableEpochsHandler(configs.EpochConfig.EnableEpochs, forking.NewGenericEpochNotifier())
	require.NoError(t, err)
	rounds, err := enablers.NewEnableRoundsHandler(*configs.RoundConfig, forking.NewGenericRoundNotifier())
	require.NoError(t, err)
	pcf.drwaConfigurationCandidate = candidate
	pcf.coreData = &factoryMock.CoreComponentsMock{EnableEpochsHandlerField: epochs, EnableRoundsHandlerField: rounds}
	var output bytes.Buffer
	at := time.UnixMilli(1720000000000)
	binding, ok := d16qualification.NativeBinding(startup, pcf.flagsConfig.WorkingDir)
	require.True(t, ok)
	// The single runner's detached original-store observation is used by the
	// actual account hook. Without it, named scopes remain but no class total.
	pcf.observeD16PreGenesis(func(o d16qualification.Observation) {
		require.Nil(t, o.Classes.Intents.Count)
		require.Nil(t, o.Classes.ImmutableCreation.Count)
		require.Len(t, o.ClassScopes, 38)
	}, at, common.EmptyTrieHash, 0)
	pcf.d16QualificationTransport = d16qualification.NewTransport(d16qualification.OriginalStore(binding, at.Add(-time.Second), 0))
	emit := func(o d16qualification.Observation) { require.NoError(t, d16qualification.Write(&output, o)) }
	pcf.observeD16PreGenesis(emit, at, common.EmptyTrieHash, 0)
	pcf.observeD16CanonicalGenesis(emit, at, bytes.Repeat([]byte{1}, 32), metaRoot)
	rows := bytes.Split(bytes.TrimSpace(output.Bytes()), []byte("\n"))
	require.Len(t, rows, 2)
	var pre, canonical d16qualification.Observation
	require.True(t, bytes.HasPrefix(rows[0], []byte(d16qualification.Prefix)))
	require.True(t, bytes.HasPrefix(rows[1], []byte(d16qualification.Prefix)))
	require.NoError(t, json.Unmarshal(rows[0][len(d16qualification.Prefix):], &pre))
	require.NoError(t, json.Unmarshal(rows[1][len(d16qualification.Prefix):], &canonical))
	require.Equal(t, "pre_genesis_account", pre.Phase)
	require.NotNil(t, pre.OriginalOwnership)
	require.True(t, pre.OriginalOwnership.OriginalStoreObservedEmpty)
	require.True(t, pre.OriginalOwnership.AccountRootObservedEmpty)
	require.False(t, pre.OriginalOwnership.NativeStorageRosterObserved)
	require.Len(t, pre.OriginalOwnership.Classes, 10)
	require.Equal(t, uint64(0), *pre.AccountJournal.Count)
	require.Equal(t, "hex32", pre.AccountRoot.Encoding)
	require.Len(t, pre.ClassScopes, 41)
	require.Equal(t, d16qualification.FreshCEBRoleScope(core.MetachainShardId), pre.ClassScopes[38])
	require.Equal(t, d16qualification.FreshRestrictionRoleScope(core.MetachainShardId), pre.ClassScopes[39])
	require.Equal(t, d16qualification.FreshACKRoleScope(core.MetachainShardId), pre.ClassScopes[40])
	require.Equal(t, "observed", pre.Classes.Intents.Availability)
	require.Zero(t, *pre.Classes.Intents.Count)
	require.False(t, *pre.Classes.Intents.Present)
	require.Equal(t, "observed", pre.Classes.ImmutableCreation.Availability)
	require.Zero(t, *pre.Classes.ImmutableCreation.Count)
	require.False(t, *pre.Classes.ImmutableCreation.Present)
	for _, count := range []d16qualification.Count{pre.Classes.CEBs, pre.Classes.AuthorityVersions,
		pre.Classes.PendingWork, pre.Classes.Restrictions,
		pre.Classes.ACKs, pre.Classes.Replay, pre.Classes.ParserReferences, pre.Classes.ContinuationEntitlements} {
		require.Nil(t, count.Count)
		require.Equal(t, "unavailable", count.Availability)
	}
	require.Len(t, canonical.ClassScopes, 1)
	require.Equal(t, 4, reads)
	require.NotNil(t, pre.EffectiveActivation)
	require.Equal(t, uint32(12), pre.EffectiveActivation.EnforcementEpoch)
	require.True(t, pre.EffectiveActivation.JointPredicateAtCoordinate)
	require.True(t, pre.EffectiveActivation.ConsumerAcceptsCoordinate)
	require.True(t, *pre.EffectiveActivation.HeaderTimeOwnerPredicate)
	require.Len(t, pre.EffectiveActivation.RelayFlags, 4)
	require.NotNil(t, canonical.MinimumGenesis)
	require.True(t, canonical.MinimumGenesis.PublicOperandsMatch)
	require.True(t, *canonical.MinimumGenesis.PlaneNormalAtZero)
	require.Zero(t, *canonical.MinimumGenesis.LocalMembershipCount)
	require.True(t, *canonical.MinimumGenesis.ReservedManagerVerified)
	require.True(t, canonical.MinimumGenesis.BudgetLimits.MatchesSelection)
	require.Equal(t, startup.Minimum.MaxEverTokens, canonical.MinimumGenesis.MaxEverTokens)
	for _, scope := range pre.ClassScopes {
		require.True(t, scope.Complete)
		require.Equal(t, "account_root", scope.RootField)
		require.Equal(t, core.MetachainShardId, scope.ShardID)
		require.Zero(t, *scope.Count.Count)
	}
	require.Equal(t, "immutable_creation_properties", canonical.ClassScopes[0].ClassID)
	require.Equal(t, "canonical_meta_root", canonical.ClassScopes[0].RootField)
	require.Zero(t, *canonical.ClassScopes[0].Count.Count)
	require.Equal(t, "canonical_genesis", canonical.Phase)
	require.Equal(t, "hex32", canonical.CanonicalMetaRoot.Encoding)
	require.Equal(t, pre.Binding, canonical.Binding)
	require.Equal(t, "validator0", canonical.Binding.Role)
	require.Nil(t, canonical.Classes.Intents.Count)
	require.Nil(t, canonical.Classes.ImmutableCreation.Count)
}

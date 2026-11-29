//go:build !race

// This file calls upstream's genesis harness (createMockArgument in
// genesisBlockCreator_test.go), which upstream does not build under the race
// detector ("//go:build !race" there). It carries the same constraint so
// that the package's test binary builds under -race; under -race these tests
// do not run, as upstream's own whole-genesis tests do not.

package process

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/genesis/mock"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/sharding/nodesCoordinator"
	"github.com/multiversx/mx-chain-go/state"
)

// qualSP238MetaGenesisArgument is upstream's genesis harness as a metachain
// node's, with one initial programme: the node's marshaller and hasher are
// the ones the existing evidence fixture is written for, and so is the
// genesis epoch.
func qualSP238MetaGenesisArgument(t *testing.T) ArgsGenesisBlockCreator {
	t.Helper()

	scAddress := bytes.Repeat([]byte{0}, 8)
	scAddress = append(scAddress, bytes.Repeat([]byte{5}, 24)...)
	nodes := &mock.InitialNodesHandlerStub{
		InitialNodesInfoCalled: func() (map[uint32][]nodesCoordinator.GenesisNodeInfoHandler, map[uint32][]nodesCoordinator.GenesisNodeInfoHandler) {
			return map[uint32][]nodesCoordinator.GenesisNodeInfoHandler{}, make(map[uint32][]nodesCoordinator.GenesisNodeInfoHandler)
		},
		MinNumberOfNodesCalled: func() uint32 { return 1 },
	}
	arg := createMockArgument(t, "testdata/genesisTest1.json", nodes, big.NewInt(22000))
	var err error
	arg.ShardCoordinator, err = sharding.NewMultiShardCoordinator(2, core.MetachainShardId)
	require.NoError(t, err)
	limits := qualStageALimits()
	// The evidence is decoded with the node's own marshaller and hasher, for
	// the genesis epoch the existing evidence fixture is written for.
	arg.GenesisEpoch, arg.StartEpochNum = 17, 17
	components, isMock := arg.Core.(*mock.CoreComponentsMock)
	require.True(t, isMock)
	components.IntMarsh, components.Hash = &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	evidence, err := drwa.DecodeInitialProgrammeEvidence(qualStageARaw(t), "synthetic", "pin", limits, arg.Core.InternalMarshalizer(), arg.Core.Hasher())
	require.NoError(t, err)
	arg.DRWAInitialProgrammes = []drwa.InitialProgrammeEvidence{evidence}
	arg.DRWAInitialProgrammeLimits = limits

	return arg
}

// SP2-38, owner decision 53: a whole genesis of a metachain node with an
// initial programme, through upstream's own genesis harness - the programme
// stage, the processors, the check that the reserved manager identity is
// free, the system contracts' deployment and the commit. The committed
// metachain state holds the reserved manager the stage wrote, and nothing
// with code lives at that address.
func TestQualSP238WholeMetaGenesisWithAnInitialProgrammeCommitsTheReservedManager(t *testing.T) {
	arg := qualSP238MetaGenesisArgument(t)
	creator, err := NewGenesisBlockCreator(arg)
	require.NoError(t, err)
	blocks, err := creator.CreateGenesisBlocks()
	require.NoError(t, err)
	require.Len(t, blocks, 3)
	require.NotNil(t, blocks[core.MetachainShardId])

	manager, err := drwa.CommittedReservedManager(arg.Accounts)
	require.NoError(t, err)
	require.Equal(t, drwa.ReservedManagerAddress(), manager)
	require.Zero(t, arg.Accounts.JournalLen(), "committed")
	// Owner decision of 27 November 2026 (SP2-29 item 7 A): the same genesis
	// committed the three budget limits it was given.
	limits := arg.DRWAInitialProgrammeLimits
	committed, err := drwa.CommittedBudgetLimits(arg.Accounts)
	require.NoError(t, err)
	require.Equal(t, drwa.RegistrationResourceLimits{Records: limits.Records, RetainedBytes: limits.RetainedBytes,
		NewRecordsPerEpoch: limits.NewRecordsPerEpoch}, committed)
	require.NoError(t, drwa.CheckCommittedBudgetLimits(arg.Accounts, committed))
	require.ErrorIs(t, drwa.CheckCommittedBudgetLimits(arg.Accounts, drwa.RegistrationResourceLimits{Records: limits.Records + 1,
		RetainedBytes: limits.RetainedBytes, NewRecordsPerEpoch: limits.NewRecordsPerEpoch}), drwa.ErrBudgetLimits)
	_, err = arg.Accounts.GetExistingAccount(manager)
	require.Error(t, err, "no account at the reserved manager identity")
}

// The same genesis on a state where something with code already lives at the
// reserved manager identity. The reserved-manager check of the genesis is not
// what answers: the programme stage refuses any non-empty native genesis
// store first, so a pre-existing account can never reach that check - only a
// system contract registered at the identity could, and the node's set of
// system contracts is fixed. The genesis is refused and the state is the
// state before it.
func TestQualSP238WholeMetaGenesisOverAnOccupiedReservedManagerIsRefusedAsANonEmptyStore(t *testing.T) {
	arg := qualSP238MetaGenesisArgument(t)
	manager := drwa.ReservedManagerAddress()
	account, err := arg.Accounts.LoadAccount(manager)
	require.NoError(t, err)
	account.(state.UserAccountHandler).SetCode([]byte("code at the reserved identity"))
	require.NoError(t, arg.Accounts.SaveAccount(account))
	before, err := arg.Accounts.Commit()
	require.NoError(t, err)
	before = bytes.Clone(before)

	creator, err := NewGenesisBlockCreator(arg)
	require.NoError(t, err)
	blocks, err := creator.CreateGenesisBlocks()
	require.ErrorContains(t, err, "DRWA provisioning requires an empty native genesis store")
	require.NotErrorIs(t, err, drwa.ErrReservedManager)
	require.Nil(t, blocks)
	require.Zero(t, arg.Accounts.JournalLen(), "the stage is rolled back")
	after, err := arg.Accounts.RootHash()
	require.NoError(t, err)
	require.Equal(t, before, after)
	_, err = drwa.CommittedReservedManager(arg.Accounts)
	require.Error(t, err, "no reserved manager was committed")
}

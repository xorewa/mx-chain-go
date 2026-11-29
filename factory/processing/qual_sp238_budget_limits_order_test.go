package processing_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/factory/mock"
	processComp "github.com/multiversx/mx-chain-go/factory/processing"
	"github.com/multiversx/mx-chain-go/process/drwa"
	componentsMock "github.com/multiversx/mx-chain-go/testscommon/components"
)

// The two refusals around the budget limits on an original-genesis start,
// and their order. FIRST, when the factory is created: the limits handed to
// the node must be the startup record's limits (NewProcessComponentsFactory,
// in place before SP2-29 item 7 A) - a node whose startup record says one
// thing and whose handed limits say another gets no factory at all, before
// any genesis and any owner. With equal limits the factory's creation goes
// past that check (it then refuses this synthetic startup record for another
// reason, its configuration overlay - not for its limits). SECOND, inside
// Create at each owner's construction: the accessor compares the startup
// record's limits with what the state committed
// (TestQualSP238ANodeWithOtherBudgetLimitsThanItsGenesisConstructsNoOwner).
//
// What follows from the two together, stated so that it is not overlooked:
// on an original-genesis start the genesis is created by this same node with
// the handed limits, which the first check has made equal to the startup
// record's; so there the second comparison can only differ if the state was
// not produced by this start's own genesis.
func TestQualSP238HandedLimitsOtherThanTheStartupRecordsAreRefusedBeforeAnyOwner(t *testing.T) {
	limits := func(newRecordsPerEpoch uint64) *config.DRWAInitialProgrammeLimits {
		return &config.DRWAInitialProgrammeLimits{Files: 2, FileBytes: 4096, AggregateBytes: 8192, RecordBytes: 4096, FieldBytes: 2048,
			RoleBytes: 64, Members: 8, Records: 100, RetainedBytes: 1 << 20, NewRecordsPerEpoch: newRecordsPerEpoch}
	}
	build := func(startup, handed *config.DRWAInitialProgrammeLimits) error {
		args := componentsMock.GetProcessComponentsFactoryArgs(mock.NewMultiShardsCoordinatorMock(2))
		args.DRWAInitialProgrammeStartup = &config.DRWAInitialProgrammeStartup{Limits: *startup}
		args.DRWAInitialProgrammeLimits = handed
		args.DRWAInitialProgrammes = make([]drwa.InitialProgrammeEvidence, 1)
		factory, err := processComp.NewProcessComponentsFactory(args)
		if err != nil {
			require.Nil(t, factory)
		}
		return err
	}
	for label, handed := range map[string]*config.DRWAInitialProgrammeLimits{
		"another rate":     limits(11),
		"no limits handed": nil,
		"zero rate handed": limits(0),
	} {
		require.ErrorIs(t, build(limits(10), handed), drwa.ErrInitialProgrammeLimits, label)
	}
	// Equal limits: the limits check is passed.
	err := build(limits(10), limits(10))
	require.NotErrorIs(t, err, drwa.ErrInitialProgrammeLimits)
	require.ErrorIs(t, err, drwa.ErrDeploymentIdentity, "the synthetic startup record is refused for its overlay, not its limits")
}

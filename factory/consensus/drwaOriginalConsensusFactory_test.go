package consensus_test

import (
	"testing"

	"github.com/multiversx/mx-chain-go/consensus/spos/sposFactory"
	consensusComp "github.com/multiversx/mx-chain-go/factory/consensus"
	"github.com/multiversx/mx-chain-go/factory/mock"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/stretchr/testify/require"
)

type originalStartupWatchdog struct {
	testscommon.WatchdogMock
	stopped []string
}

func (w *originalStartupWatchdog) Stop(id string) {
	w.stopped = append(w.stopped, id)
}

func TestDRWAOriginalGenerationConsensusFactoryReleasesChronologyOnFailure(t *testing.T) {
	args := createMockConsensusComponentsFactoryArgs()
	args.DRWAOriginalStartup = true
	args.Config.Consensus.Type = "unsupported original consensus type"
	watchdog := &originalStartupWatchdog{}
	args.CoreComponents.(*mock.CoreComponentsMock).WatchdogTimer = watchdog
	factory, err := consensusComp.NewConsensusComponentsFactory(args)
	require.NoError(t, err)

	components, err := factory.Create()

	require.Nil(t, components)
	require.ErrorIs(t, err, sposFactory.ErrInvalidConsensusType)
	require.Equal(t, []string{"chronology"}, watchdog.stopped)
}

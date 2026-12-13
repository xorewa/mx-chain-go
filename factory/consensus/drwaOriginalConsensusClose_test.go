package consensus

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/consensus"
	"github.com/multiversx/mx-chain-go/consensus/mock"
	"github.com/multiversx/mx-chain-go/factory"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/stretchr/testify/require"
)

type originalStartupChronology struct {
	consensus.ChronologyHandler
	close func() error
}

func (owner *originalStartupChronology) Close() error         { return owner.close() }
func (owner *originalStartupChronology) IsInterfaceNil() bool { return owner == nil }

type originalStartupWorker struct {
	factory.ConsensusWorker
	close func() error
}

func (owner *originalStartupWorker) Close() error         { return owner.close() }
func (owner *originalStartupWorker) IsInterfaceNil() bool { return owner == nil }

type originalStartupBootstrapper struct {
	process.Bootstrapper
	close func() error
}

func (owner *originalStartupBootstrapper) Close() error         { return owner.close() }
func (owner *originalStartupBootstrapper) IsInterfaceNil() bool { return owner == nil }

func TestDRWAOriginalGenerationConsensusCloseJoinsErrorsAndReleasesAllOwners(t *testing.T) {
	chronologyErr := errors.New("chronology close")
	blacklistErr := errors.New("blacklist close")
	var closed []string
	closeOwner := func(name string, err error) func() error {
		return func() error {
			closed = append(closed, name)
			return err
		}
	}
	components := &consensusComponents{
		drwaOriginalStartup: true,
		chronology:          &originalStartupChronology{close: closeOwner("chronology", chronologyErr)},
		worker:              &originalStartupWorker{close: closeOwner("worker", nil)},
		bootstrapper:        &originalStartupBootstrapper{close: closeOwner("bootstrapper", nil)},
		peerBlacklistHandler: &mock.PeerBlacklistHandlerStub{
			CloseCalled: closeOwner("blacklist", blacklistErr),
		},
	}

	err := components.Close()

	require.ErrorIs(t, err, chronologyErr)
	require.ErrorIs(t, err, blacklistErr)
	require.Equal(t, []string{"chronology", "worker", "bootstrapper", "blacklist"}, closed)

	closed = nil
	partial := &consensusComponents{
		drwaOriginalStartup: true,
		chronology:          (*originalStartupChronology)(nil),
		bootstrapper:        &originalStartupBootstrapper{close: closeOwner("bootstrapper", nil)},
	}
	require.NoError(t, partial.Close())
	require.Equal(t, []string{"bootstrapper"}, closed)
}

package status

import (
	"errors"
	"testing"

	errorsMx "github.com/multiversx/mx-chain-go/errors"
	"github.com/multiversx/mx-chain-go/outport"
	factoryMocks "github.com/multiversx/mx-chain-go/testscommon/factory"
	"github.com/multiversx/mx-chain-go/testscommon/statusHandler"
	"github.com/stretchr/testify/require"
)

type x20VersionChecker struct{ starts, closes int }

func (v *x20VersionChecker) StartCheckSoftwareVersion() { v.starts++ }
func (v *x20VersionChecker) IsInterfaceNil() bool       { return v == nil }
func (v *x20VersionChecker) Close() error               { v.closes++; return nil }

type x20UnpublishedOutport struct {
	outport.OutportHandler
	close func() error
}

func (o x20UnpublishedOutport) Close() error { return o.close() }

func TestDRWAOriginalGenerationStatusStartsOnlyAfterPollingHandoff(t *testing.T) {
	for _, mode := range []string{"capture aborted", "capture finished"} {
		t.Run(mode, func(t *testing.T) {
			var version x20VersionChecker
			var closed int
			outportErr := errors.New("outport close failed")
			owner := &managedStatusComponents{
				statusComponents: &statusComponents{
					softwareVersion: &version,
					outportHandler: x20UnpublishedOutport{close: func() error {
						closed++
						return outportErr
					}},
					cancelFunc: func() {},
				},
				statusComponentsFactory: &statusComponentsFactory{
					deferSoftwareVersionCheck: true,
					statusCoreComponents: &factoryMocks.StatusCoreComponentsStub{
						AppStatusHandlerField: &statusHandler.AppStatusHandlerStub{},
					},
				},
			}
			if mode == "capture aborted" {
				require.ErrorIs(t, owner.Close(), outportErr)
				require.Zero(t, version.starts)
				require.Equal(t, 1, closed)
			} else {
				// An invalid poll interval keeps this test synchronous. The handoff
				// still starts the deferred software check before polling setup.
				require.ErrorIs(t, owner.StartPolling(), errorsMx.ErrStatusPollingInit)
				require.Equal(t, 1, version.starts)
				require.NoError(t, owner.Close())
				require.Zero(t, closed, "the published outport has its own closer")
			}
			require.Equal(t, 1, version.closes)
			require.NoError(t, owner.Close())
			require.Nil(t, owner.statusComponents)
		})
	}
}

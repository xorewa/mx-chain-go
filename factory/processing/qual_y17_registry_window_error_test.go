package processing

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// Use the real separate native window store and encoded header/proof records.
// Both native pin units must take the same reconcile path after expiry.
func TestQualY17SeparateWindowPinUnitsPastValidity(t *testing.T) {
	for _, unit := range []dataRetriever.UnitType{dataRetriever.BlockHeaderUnit, dataRetriever.ProofsUnit} {
		for _, mode := range []string{"certificate changed", "stable unreadable root", "settled selection advanced"} {
			t.Run(unit.String()+"/"+mode, func(t *testing.T) {
				o := newQualT4Owner(t)
				n, err := claudeExt4Open(t, t.TempDir(), true)
				require.NoError(t, err)
				defer func() {
					if n != nil {
						n.close()
					}
				}()
				o.source.windowStore = n.e.windowStore
				o.source.retention.window = n.e.windowStore
				o.source.windowValidity = 596000
				o.frontier.TimestampMs = 1000 + 596000 + 1
				frontierRaw, frontierHash := o.encode(o.frontier)
				o.frontierHash, o.selected = frontierHash, frontierHash
				origRaw, _ := o.encode(o.origin)
				require.NoError(t, o.source.PinNativeWindowRecord(dataRetriever.BlockHeaderUnit, o.origin, o.originHash, origRaw, nil, nil))
				proof := claudeExt4Proof(t, claudeExt4Header{header: o.origin, hash: o.originHash}, 0x0f)
				require.NoError(t, o.source.PinNativeWindowRecord(dataRetriever.ProofsUnit, o.origin, o.originHash, proof, nil, nil))
				o.source.registryOrigins = func([]byte) (map[string]struct{}, error) {
					switch mode {
					case "certificate changed":
						return nil, vm.DRWAWorkPending(errors.New("certificate changed during root read"))
					case "settled selection advanced":
						o.nonce++
						return nil, vm.DRWALocalRecordFault("old root", errors.New("root retired during read"))
					default:
						return nil, vm.DRWALocalRecordFault("root read", errors.New("unreadable trie root"))
					}
				}
				pinRaw := frontierRaw
				if unit == dataRetriever.ProofsUnit {
					pinRaw = claudeExt4Proof(t, claudeExt4Header{header: o.frontier, hash: frontierHash}, 0x07)
				}
				pinErr := o.source.PinNativeWindowRecord(unit, o.frontier, frontierHash, pinRaw, o.frontier, frontierHash)
				if mode == "stable unreadable root" {
					require.ErrorIs(t, pinErr, vm.ErrDRWAExecution)
					require.Contains(t, nativeWindowSteps(pinErr), "advance frontier / reconcile registry")
					o.source.RecordNativeWindowFault(pinErr)
					require.True(t, o.source.windowRevoked)
				} else {
					require.NoError(t, pinErr)
					require.False(t, o.source.windowRevoked)
				}
				_, err = o.source.windowStore.read(dataRetriever.BlockHeaderUnit, o.originHash, nil)
				require.NoError(t, err, "expired origin header must be retained")
				_, err = o.source.windowStore.read(dataRetriever.ProofsUnit, o.originHash, nil)
				require.NoError(t, err, "expired origin proof must be retained")
				restarted, restartErr := n.softRestart()
				if mode == "stable unreadable root" {
					require.ErrorIs(t, restartErr, errNativeWindowContinuity)
					n = nil
				} else {
					require.NoError(t, restartErr)
					n = restarted
					_, err = n.e.windowStore.read(dataRetriever.BlockHeaderUnit, o.originHash, nil)
					require.NoError(t, err, "deferred origin survives restart")
				}
			})
		}
	}
}

// The last-result root is the one selected by the settled header. A changed
// registry read must not release its expired BlockHeaderUnit pin or revoke
// native continuity; a stable unreadable root must still fail closed.
func TestQualY17RegistryWindowOriginReadClass(t *testing.T) {
	for _, tc := range []struct {
		name      string
		readErr   error
		wantClass vm.DRWAErrorClass
	}{
		{"pending certificate", vm.DRWAWorkPending(errors.New("certificate changed during root read")), vm.DRWAPending},
		{"unreadable root", vm.DRWALocalRecordFault("root read", errors.New("unreadable trie root")), vm.DRWANodeLocal},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := newQualT4Owner(t)
			read := o.source.registryOrigins
			o.source.registryOrigins = func([]byte) (map[string]struct{}, error) { return nil, tc.readErr }
			_, got, err := o.source.registryWindowSnapshot(o.frontier, o.frontierHash)
			require.Nil(t, got)
			require.ErrorIs(t, err, tc.readErr)
			require.Equal(t, tc.wantClass, vm.ClassOfDRWAError(err))
			if tc.wantClass == vm.DRWAPending {
				require.NoError(t, o.source.AdvanceNativeWindow(o.frontier, o.frontierHash))
				_, err = o.source.retention.read(dataRetriever.BlockHeaderUnit, o.origin.Epoch, o.originHash)
				require.NoError(t, err, "pending read cannot release the origin")
				o.source.registryOrigins = read
				require.NoError(t, o.source.AdvanceNativeWindow(o.frontier, o.frontierHash))
			}
		})
	}
}

func TestQualY17AdvancedSelectionOutranksOldRootReadFailure(t *testing.T) {
	o := newQualT4Owner(t)
	readErr := vm.DRWALocalRecordFault("old selected root", errors.New("root retired during read"))
	o.source.registryOrigins = func([]byte) (map[string]struct{}, error) {
		o.nonce++
		return nil, readErr
	}
	_, _, err := o.source.registryWindowSnapshot(o.frontier, o.frontierHash)
	require.ErrorIs(t, err, errSettledSelectionAdvanced)
	require.ErrorIs(t, err, readErr)
	o.nonce = o.frontier.Nonce
	_, err = o.source.retention.read(dataRetriever.BlockHeaderUnit, o.origin.Epoch, o.originHash)
	require.NoError(t, err)
}

func TestQualY17PendingReadPastCertificateValidityRetainsHeader(t *testing.T) {
	o := newQualT4Owner(t)
	o.source.windowValidity = 596000
	o.frontier.TimestampMs = 1000 + 596000 + 1
	_, o.frontierHash = o.encode(o.frontier)
	o.selected = o.frontierHash
	o.source.registryOrigins = func([]byte) (map[string]struct{}, error) {
		return nil, vm.DRWAWorkPending(errors.New("certificate changed during root read"))
	}
	require.NoError(t, o.source.AdvanceNativeWindow(o.frontier, o.frontierHash))
	_, err := o.source.retention.read(dataRetriever.BlockHeaderUnit, o.origin.Epoch, o.originHash)
	require.NoError(t, err)
}

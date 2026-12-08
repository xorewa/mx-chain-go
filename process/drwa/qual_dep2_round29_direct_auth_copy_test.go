package drwa

import (
	"errors"
	"testing"

	nativeTx "github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"
)

// Test-only serialization failure while handling a genuinely signed
// original. The first native authentication and signature checks use the
// original codec; only the subsequent detached copy may fail.
type dep2Round29OriginalCopyFailure struct {
	marshal.Marshalizer
	marshals, unmarshals       int
	failMarshal, failUnmarshal bool
	err                        error
}

func (m *dep2Round29OriginalCopyFailure) Marshal(obj interface{}) ([]byte, error) {
	if _, ok := obj.(*nativeTx.Transaction); ok {
		m.marshals++
		if m.failMarshal && m.marshals == 3 {
			return nil, m.err
		}
	}
	return m.Marshalizer.Marshal(obj)
}

func (m *dep2Round29OriginalCopyFailure) Unmarshal(obj interface{}, raw []byte) error {
	if _, ok := obj.(*nativeTx.Transaction); ok {
		m.unmarshals++
		if m.failUnmarshal && m.unmarshals == 2 {
			return m.err
		}
	}
	return m.Marshalizer.Unmarshal(obj, raw)
}

// TEST ONLY standing synthetic lifecycle and policy fixture with real
// native signature checks. These are refusing original-journal tests;
// no protected transfer, fee, eligibility or positive route is admitted.
func TestDep2Round29DirectOriginalRefusesUnavailableAuthenticatedCopy(t *testing.T) {
	offline := errors.New("test-only native original copy unavailable")
	for _, tc := range []struct {
		name                                   string
		badBinding, failMarshal, failUnmarshal bool
		want                                   error
		wantMarshals, wantUnmarshals           int
	}{
		{"different original binding", true, false, false, errDirectHolderRoute, 2, 1},
		{"authenticated copy marshal unavailable", false, true, false, offline, 3, 1},
		{"authenticated copy unmarshal unavailable", false, false, true, offline, 3, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := directRouteWorld(t)
			codec := &dep2Round29OriginalCopyFailure{Marshalizer: f.source.ProtoMarshalizer,
				failMarshal: tc.failMarshal, failUnmarshal: tc.failUnmarshal, err: offline}
			f.source.ProtoMarshalizer = codec
			if tc.badBinding {
				f.input.OriginalTxHash = nil
			}
			root, err := f.w.db.RootHash()
			require.NoError(t, err)
			journal, outputs := f.w.db.JournalLen(), len(f.w.owner.outputs)
			sourcePosition, destinationPosition := f.w.position(0, f.tx.SndAddr), f.w.position(0, f.tx.RcvAddr)
			supply := f.w.recordsSupply(t).accounting.liveSupply.Uint64()
			out, gas, err := f.run(t)
			require.ErrorIs(t, err, tc.want)
			require.Nil(t, out)
			require.Zero(t, gas)
			require.Zero(t, f.host.preludes)
			require.Zero(t, f.host.quotes)
			require.Zero(t, f.host.checks)
			require.Equal(t, tc.wantMarshals, codec.marshals)
			require.Equal(t, tc.wantUnmarshals, codec.unmarshals)
			after, err := f.w.db.RootHash()
			require.NoError(t, err)
			require.Equal(t, root, after)
			require.Equal(t, journal, f.w.db.JournalLen())
			require.Len(t, f.w.owner.outputs, outputs)
			require.Equal(t, sourcePosition, f.w.position(0, f.tx.SndAddr))
			require.Equal(t, destinationPosition, f.w.position(0, f.tx.RcvAddr))
			require.Equal(t, supply, f.w.recordsSupply(t).accounting.liveSupply.Uint64())
		})
	}
}

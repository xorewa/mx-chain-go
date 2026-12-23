package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

var y04SetupCodecCases = []struct {
	name  string
	wrap  func(error) error
	class vm.DRWAErrorClass
}{
	{"local", func(err error) error { return vm.DRWALocalRecordFault("selected setup codec", err) }, vm.DRWANodeLocal},
	{"pending", vm.DRWAWorkPending, vm.DRWAPending},
}

func y04AssertSetupCodecFault(t *testing.T, n *sp238SNode, root []byte, journal int, err, cause error, class vm.DRWAErrorClass) {
	t.Helper()
	require.ErrorIs(t, err, ErrSetupShard)
	require.ErrorIs(t, err, cause)
	require.Equal(t, class, vm.ClassOfDRWAError(err))
	require.Equal(t, root, n.root())
	require.Equal(t, journal, n.store.JournalLen())
}

// The retained initialized item is selected before its native Batch decode.
func TestY04RecheckSetupReadinessKeepsSelectedDecoderFault(t *testing.T) {
	for _, tc := range y04SetupCodecCases {
		t.Run(tc.name, func(t *testing.T) {
			_, ceb, shards := sp238SShards(t, "burn-and-retire")
			n := shards[0]
			sp238SMadeReady(t, n, ceb)
			setup := n.withSetup()
			token := []byte(sp238SToken)
			require.NoError(t, setup.VerifySetupReadiness(token, 1))
			raw := n.value(sp238SOuterKeyPlain(setupInitializedPrefix, sp238SToken))
			require.NotEmpty(t, raw)
			root, journal := n.root(), n.store.JournalLen()
			cause := errors.New("selected setup initialized decoder unavailable")
			native := setup.codec.marshaller
			reached := 0
			setup.codec.marshaller = &testscommon.MarshallerStub{
				MarshalCalled: native.Marshal,
				UnmarshalCalled: func(obj interface{}, data []byte) error {
					if bytes.Equal(data, raw) {
						reached++
						return tc.wrap(cause)
					}
					return native.Unmarshal(obj, data)
				},
			}
			err := setup.VerifySetupReadiness(token, 1)
			require.Equal(t, 1, reached)
			y04AssertSetupCodecFault(t, n, root, journal, err, cause, tc.class)
		})
	}
}

// The seal owner asks the setup owner to read its selected current pointer.
func TestY04RecheckSetupSealViewKeepsPointerDecoderFault(t *testing.T) {
	for _, tc := range y04SetupCodecCases {
		t.Run(tc.name, func(t *testing.T) {
			_, ceb, shards := sp238SShards(t, "preserve-and-close")
			n := shards[ceb.body.supplyOriginShard]
			sp238SMadeReady(t, n, ceb)
			setup := n.withSetup()
			token, binding := []byte(sp238SToken), sp238SSealBinding(t, ceb)
			_, _, err := setup.SealStateItem(token, 1, binding)
			require.NoError(t, err)
			tokenKey, err := setup.codec.frame(token)
			require.NoError(t, err)
			pointer := n.value(append([]byte(currentLocalPointerPrefix), tokenKey...))
			require.NotEmpty(t, pointer)
			root, journal := n.root(), n.store.JournalLen()
			cause := errors.New("selected setup current pointer decoder unavailable")
			native := setup.codec.marshaller
			reached := 0
			setup.codec.marshaller = &testscommon.MarshallerStub{
				MarshalCalled: native.Marshal,
				UnmarshalCalled: func(obj interface{}, data []byte) error {
					if bytes.Equal(data, pointer) {
						reached++
						return tc.wrap(cause)
					}
					return native.Unmarshal(obj, data)
				},
			}
			_, _, err = setup.SealStateItem(token, 1, binding)
			require.Equal(t, 1, reached)
			y04AssertSetupCodecFault(t, n, root, journal, err, cause, tc.class)
		})
	}
}

// Produce consumes verifyBinding; only the generated required-shard-set
// encoding is faulted, after the canonical binding itself has decoded.
func TestY04RecheckSetupBindingKeepsShardSetEncoderFault(t *testing.T) {
	for _, tc := range y04SetupCodecCases {
		t.Run(tc.name, func(t *testing.T) {
			_, ceb, shards := sp238SShards(t, "burn-and-retire")
			n := shards[0]
			sp238SMadeReady(t, n, ceb)
			setup := n.withSetup()
			token, binding := []byte(sp238SToken), sp238SReady(t, ceb)
			require.NoError(t, setup.Produce(token, 1, setupReadinessPhase, binding))
			root, journal := n.root(), n.store.JournalLen()
			cause := errors.New("setup required shard set encoder unavailable")
			native := setup.codec.marshaller
			matched, reached := 0, 0
			setup.codec.marshaller = &testscommon.MarshallerStub{
				MarshalCalled: func(obj interface{}) ([]byte, error) {
					if value, ok := obj.(*batch.Batch); ok && len(value.Data) == 3 &&
						bytes.Equal(value.Data[0], binary.BigEndian.AppendUint32(nil, 0)) &&
						bytes.Equal(value.Data[1], binary.BigEndian.AppendUint32(nil, 1)) &&
						bytes.Equal(value.Data[2], binary.BigEndian.AppendUint32(nil, 2)) {
						matched++
						if matched == 2 { // first canonicalizes the binding; second is verifyBinding's required-set frame
							reached++
							return nil, tc.wrap(cause)
						}
					}
					return native.Marshal(obj)
				},
				UnmarshalCalled: native.Unmarshal,
			}
			err := setup.Produce(token, 1, setupReadinessPhase, binding)
			require.Equal(t, 2, matched)
			require.Equal(t, 1, reached)
			y04AssertSetupCodecFault(t, n, root, journal, err, cause, tc.class)
		})
	}
}

// Produce consumes quiesce after a real local seal acknowledgement; its
// selected acknowledgement decoder must not turn a local fault into content.
func TestY04RecheckSetupQuiescenceKeepsSealAckDecoderFault(t *testing.T) {
	for _, tc := range y04SetupCodecCases {
		t.Run(tc.name, func(t *testing.T) {
			_, ceb, shards := sp238SShards(t, "burn-and-retire")
			n := shards[2]
			sp238SMadeReady(t, n, ceb)
			binding := sp238SSeal(t, n, ceb)
			setup := n.withSetup()
			require.NoError(t, setup.SetQuiescenceSource(&sp238SEffects{root: bytes.Clone(common.EmptyTrieHash)}))
			token := []byte(sp238SToken)
			sealKey := append([]byte(lifecycleSealAckPrefix), qualRecordFrame(token, []byte("SETUP_SEALED"))...)
			sealed := n.value(sealKey)
			require.NotEmpty(t, sealed)
			fields, err := setup.codec.unframe(sealed, 2)
			require.NoError(t, err)
			require.Equal(t, binary.BigEndian.AppendUint64(nil, 1), fields[0])
			root, journal := n.root(), n.store.JournalLen()
			cause := errors.New("selected setup seal acknowledgement decoder unavailable")
			native := setup.codec.marshaller
			reached := 0
			setup.codec.marshaller = &testscommon.MarshallerStub{
				MarshalCalled: native.Marshal,
				UnmarshalCalled: func(obj interface{}, data []byte) error {
					if bytes.Equal(data, sealed) {
						reached++
						return tc.wrap(cause)
					}
					return native.Unmarshal(obj, data)
				},
			}
			err = setup.Produce(token, 1, setupQuiescencePhase, binding)
			require.Equal(t, 1, reached)
			y04AssertSetupCodecFault(t, n, root, journal, err, cause, tc.class)
		})
	}
}

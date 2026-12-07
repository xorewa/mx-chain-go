package guardian

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/guardians"
	marshalFactory "github.com/multiversx/mx-chain-core-go/marshal/factory"
	"github.com/multiversx/mx-chain-go/common/forking"
	stateMocks "github.com/multiversx/mx-chain-go/testscommon/state"
	"github.com/stretchr/testify/require"
)

// A detached ordinary public guardian metadata readback. No guardian setting,
// signing, transaction, storage mutation, or protected operation is performed.
func TestQualSP244OrdinaryGuardianReadbackAgreement(t *testing.T) {
	for _, tc := range []struct {
		name                    string
		configured              []*guardians.Guardian
		wantActive, wantPending *guardians.Guardian
	}{
		{
			name: "active public metadata",
			configured: []*guardians.Guardian{
				{Address: []byte("ordinary-public-first"), ActivationEpoch: 6, ServiceUID: []byte("public-service-A")},
			},
			wantActive: &guardians.Guardian{Address: []byte("ordinary-public-first"), ActivationEpoch: 6, ServiceUID: []byte("public-service-A")},
		},
		{
			name: "active and pending public metadata",
			configured: []*guardians.Guardian{
				{Address: []byte("ordinary-public-first"), ActivationEpoch: 6, ServiceUID: []byte("public-service-A")},
				{Address: []byte("ordinary-public-second"), ActivationEpoch: 12, ServiceUID: []byte("public-service-B")},
			},
			wantActive:  &guardians.Guardian{Address: []byte("ordinary-public-first"), ActivationEpoch: 6, ServiceUID: []byte("public-service-A")},
			wantPending: &guardians.Guardian{Address: []byte("ordinary-public-second"), ActivationEpoch: 12, ServiceUID: []byte("public-service-B")},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			serializer, err := marshalFactory.NewMarshalizer("gogo protobuf")
			require.NoError(t, err)
			encoded, err := serializer.Marshal(&guardians.Guardians{Slice: tc.configured})
			require.NoError(t, err)
			baseline := bytes.Clone(encoded)
			epochs := forking.NewGenericEpochNotifier()
			t.Cleanup(epochs.UnRegisterAll)
			handler, err := NewGuardedAccount(serializer, epochs, 2)
			require.NoError(t, err)
			handler.EpochConfirmed(10, 0)
			reads := 0
			account := &stateMocks.UserAccountStub{
				RetrieveValueCalled: func(_ []byte) ([]byte, uint32, error) {
					reads++
					return bytes.Clone(encoded), 0, nil
				},
			}
			for pass := 0; pass < 2; pass++ {
				active, pending, err := handler.GetConfiguredGuardians(account)
				require.NoError(t, err)
				require.Equal(t, tc.wantActive, active)
				require.Equal(t, tc.wantPending, pending)
				address, err := handler.GetActiveGuardian(account)
				require.NoError(t, err)
				require.Equal(t, tc.wantActive.Address, address)
				require.True(t, handler.HasActiveGuardian(account))
				require.Equal(t, tc.wantPending != nil, handler.HasPendingGuardian(account))
				require.Equal(t, baseline, encoded)
			}
			require.Equal(t, 8, reads)
		})
	}
}

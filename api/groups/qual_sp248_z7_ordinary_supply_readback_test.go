package groups_test

import (
	"bytes"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/api/groups"
	"github.com/multiversx/mx-chain-go/api/mock"
	"github.com/multiversx/mx-chain-go/api/shared"
	"github.com/multiversx/mx-chain-go/dblookupext/esdtSupply"
	factoryMock "github.com/multiversx/mx-chain-go/factory/mock"
	"github.com/multiversx/mx-chain-go/node"
	"github.com/multiversx/mx-chain-go/testscommon/dblookupext"
	storageStubs "github.com/multiversx/mx-chain-go/testscommon/storage"
	"github.com/stretchr/testify/require"
)

// The existing ordinary history DTO fixtures are transported through the real
// supplies getter, node conversion and public HTTP response in one read-only
// in-process check. This is not a DRWA accounting or admission endpoint.
func TestQualSP248Z7OrdinarySupplyPublicReadback(t *testing.T) {
	asBigInt := func(value string) *big.Int {
		n, ok := new(big.Int).SetString(value, 10)
		require.True(t, ok)
		return n
	}
	for _, tc := range []struct {
		name, token, supply, burned, minted string
		stored                              *esdtSupply.SupplyESDT
	}{
		{"recorded", "ordinary-abcdef", "18446744073709551617", "5", "18446744073709551622", &esdtSupply.SupplyESDT{Supply: asBigInt("18446744073709551617"), Burned: big.NewInt(5), Minted: asBigInt("18446744073709551622")}},
		{"recomputed", "ordinary-fedcba", "12345678901234567890", "0", "0", &esdtSupply.SupplyESDT{Supply: asBigInt("12345678901234567890"), RecomputedSupply: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			codec := &marshal.GogoProtoMarshalizer{}
			wire, err := codec.Marshal(tc.stored)
			require.NoError(t, err)
			reads, otherReads, writes, historyCalls := 0, 0, 0, 0
			store := &storageStubs.StorerStub{
				GetCalled: func(key []byte) ([]byte, error) {
					reads++
					require.Equal(t, []byte(tc.token), key)
					return bytes.Clone(wire), nil
				},
				PutCalled: func(_, _ []byte) error { writes++; return nil },
			}
			other := &storageStubs.StorerStub{
				GetCalled: func([]byte) ([]byte, error) { otherReads++; return nil, nil },
				PutCalled: func(_, _ []byte) error { writes++; return nil },
			}
			processor, err := esdtSupply.NewSuppliesProcessor(codec, store, other, other)
			require.NoError(t, err)
			history := &dblookupext.HistoryRepositoryStub{
				GetESDTSupplyCalled: func(token string) (*esdtSupply.SupplyESDT, error) {
					historyCalls++
					require.Equal(t, tc.token, token)
					return processor.GetESDTSupply(token)
				},
			}
			n, err := node.NewNode(node.WithProcessComponents(&factoryMock.ProcessComponentsMock{HistoryRepositoryInternal: history}))
			require.NoError(t, err)
			group, err := groups.NewNetworkGroup(&mock.FacadeStub{GetTokenSupplyCalled: n.GetTokenSupply})
			require.NoError(t, err)
			server := startWebServer(group, "network", getNetworkRoutesConfig())
			resp := httptest.NewRecorder()
			server.ServeHTTP(resp, httptest.NewRequest(http.MethodGet, "/network/esdt/supply/"+tc.token, nil))
			require.Equal(t, http.StatusOK, resp.Code)
			var got map[string]interface{}
			require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &got))
			require.Equal(t, map[string]interface{}{
				"data":  map[string]interface{}{"initialMinted": "", "supply": tc.supply, "burned": tc.burned, "minted": tc.minted, "recomputedSupply": tc.stored.RecomputedSupply},
				"error": "", "code": string(shared.ReturnCodeSuccess),
			}, got)
			// A recorded observation represents conserved gross and burned
			// quantities. A recomputed observation has no recorded history totals.
			if !tc.stored.RecomputedSupply {
				data := got["data"].(map[string]interface{})
				remaining := new(big.Int).Sub(asBigInt(data["minted"].(string)), asBigInt(data["burned"].(string)))
				require.Equal(t, asBigInt(data["supply"].(string)), remaining)
			}
			require.Equal(t, 1, reads)
			require.Equal(t, 1, historyCalls)
			require.Zero(t, otherReads)
			require.Zero(t, writes)
		})
	}
}

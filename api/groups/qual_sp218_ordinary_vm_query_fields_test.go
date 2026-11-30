package groups_test

import (
	"encoding/hex"
	"math/big"
	"net/http"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/api"
	"github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/api/groups"
	"github.com/multiversx/mx-chain-go/api/mock"
	"github.com/multiversx/mx-chain-go/process"
)

// An ordinary read-only VM display request preserves all typed fields at the facade boundary.
func TestQualSP218OrdinaryVMQueryFields(t *testing.T) {
	scAddress, err := hex.DecodeString(dummyScAddress)
	require.NoError(t, err)
	callerAddress := []byte{1, 2, 3, 4}
	calls := 0
	facade := &mock.FacadeStub{
		DecodeAddressPubkeyCalled: func(value string) ([]byte, error) {
			return hex.DecodeString(value)
		},
		ExecuteSCQueryHandler: func(query *process.SCQuery) (*vm.VMOutputApi, api.BlockInfo, error) {
			calls++
			require.Equal(t, scAddress, query.ScAddress)
			require.Equal(t, callerAddress, query.CallerAddr)
			require.Equal(t, "getTokenInfo", query.FuncName)
			require.Equal(t, [][]byte{{0xab, 0xcd}, {0x01}}, query.Arguments)
			require.Equal(t, big.NewInt(17), query.CallValue)
			require.True(t, query.SameScState)
			require.True(t, query.ShouldBeSynced)
			return &vm.VMOutputApi{ReturnData: [][]byte{[]byte("ordinary")}}, api.BlockInfo{}, nil
		},
	}
	req := groups.VMValueRequest{
		ScAddress:      dummyScAddress,
		CallerAddr:     hex.EncodeToString(callerAddress),
		FuncName:       "getTokenInfo",
		Args:           []string{"abcd", "01"},
		CallValue:      "17",
		SameScState:    true,
		ShouldBeSynced: true,
	}
	var response simpleResponse
	require.Equal(t, http.StatusOK, doPost(t, facade, "/vm-values/string", req, &response))
	require.Empty(t, response.Error)
	require.Equal(t, "ordinary", response.Data)
	require.Equal(t, 1, calls)
}

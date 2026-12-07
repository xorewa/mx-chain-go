package processorV2

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// The ordinary native refund constructor owns local developer rewards
// and constructs remote results; it neither pays a remote account locally
// nor changes the original identity of an ordinary SCR.
func TestQualF4StdNativeRefundRouteReadback(t *testing.T) {
	for _, tc := range []struct {
		name             string
		callType         vmData.CallType
		sourceRemote     bool
		localBeneficiary bool
	}{
		{"local-contract-direct", vmData.DirectCall, false, true},
		{"local-contract-callback", vmData.AsynchronousCallBack, true, true},
		{"remote-contract-direct", vmData.DirectCall, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			contract := func(tag, shard byte) []byte {
				a := make([]byte, 32)
				a[8], a[10], a[31] = 5, tag, shard
				require.True(t, core.IsSmartContractAddress(a))
				return a
			}
			var sourceShard byte
			if tc.sourceRemote {
				sourceShard = 1
			}
			source, destination := contract(1, sourceShard), contract(2, 0)
			db := qualPartialsR01Accounts(t)
			localAccounts := [][]byte{destination}
			if !tc.sourceRemote {
				localAccounts = append(localAccounts, source)
			}
			for _, address := range localAccounts {
				a, err := db.LoadAccount(address)
				require.NoError(t, err)
				user := a.(state.UserAccountHandler)
				require.NoError(t, user.AddToBalance(big.NewInt(1000)))
				user.AddToDeveloperReward(big.NewInt(5))
				require.NoError(t, db.SaveAccount(user))
			}
			startRoot, err := db.Commit()
			require.NoError(t, err)
			shards := mock.NewMultiShardsCoordinatorMock(2)
			shards.ComputeIdCalled = func(address []byte) uint32 { return uint32(address[31]) }
			codec, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
			args := createMockSmartContractProcessorArguments()
			args.AccountsDB, args.Marshalizer, args.Hasher, args.ShardCoordinator = db, codec, hasher, shards
			sc, err := NewSmartContractProcessorV2(args)
			require.NoError(t, err)
			original := hasher.Compute("ordinary originating contract call")
			previous := hasher.Compute("ordinary previous result")
			incoming := &smartContractResult.SmartContractResult{
				SndAddr: source, RcvAddr: destination, Nonce: 7, Value: big.NewInt(0),
				OriginalTxHash: original, PrevTxHash: previous, GasLimit: 100, GasPrice: 2, CallType: tc.callType,
			}
			hash, err := core.CalculateHash(codec, hasher, incoming)
			require.NoError(t, err)
			output := &vmcommon.VMOutput{
				ReturnCode: vmcommon.Ok, GasRemaining: 20,
				ReturnData: [][]byte{[]byte("receipt")},
			}
			extraResults, senderResult, relayerResult, err := sc.createSCRForSenderAndRelayerAndRefundGas(&outputDataFromCall{
				tx: incoming, txHash: hash, vmInput: &vmcommon.VMInput{CallType: tc.callType}, vmOutput: output,
			})
			require.NoError(t, err)
			require.Empty(t, extraResults)
			require.Nil(t, relayerResult)
			beneficiary := source
			if tc.callType == vmData.AsynchronousCallBack {
				beneficiary = destination
			}
			require.Equal(t, beneficiary, senderResult.RcvAddr)
			require.Equal(t, destination, senderResult.SndAddr)
			require.Equal(t, uint64(8), senderResult.Nonce)
			require.Equal(t, big.NewInt(40), senderResult.Value)
			require.Equal(t, hash, senderResult.PrevTxHash)
			require.Equal(t, original, senderResult.OriginalTxHash)
			require.Equal(t, uint64(2), senderResult.GasPrice)
			require.Zero(t, senderResult.GasLimit)
			require.Equal(t, vmData.DirectCall, senderResult.CallType)
			require.Equal(t, []byte("@6f6b@72656365697074"), senderResult.Data)

			root, err := db.Commit()
			require.NoError(t, err)
			if !tc.localBeneficiary {
				require.Equal(t, startRoot, root)
			}
			require.NoError(t, db.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
			for _, address := range localAccounts {
				a, err := db.GetExistingAccount(address)
				require.NoError(t, err)
				user := a.(state.UserAccountHandler)
				wantReward := int64(5)
				if bytes.Equal(address, beneficiary) {
					wantReward = 45
				}
				require.Equal(t, big.NewInt(wantReward), user.GetDeveloperReward())
				require.Equal(t, big.NewInt(1000), user.GetBalance())
				require.Zero(t, user.GetNonce())
			}
		})
	}
}

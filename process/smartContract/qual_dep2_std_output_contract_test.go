package smartContract

import (
	"bytes"
	"encoding/hex"
	"math/big"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/testscommon/marshallerMock"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-common-go/parsers"
	"github.com/stretchr/testify/require"
)

func TestDep2StandardMultiTokenCallbackData(t *testing.T) {
	sender, recipient := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	coord := &mock.CoordinatorStub{SelfIdCalled: func() uint32 { return 2 }, ComputeIdCalled: func(addr []byte) uint32 { return uint32(addr[31]) }}
	parser, err := parsers.NewESDTTransferParser(&marshallerMock.MarshalizerMock{})
	require.NoError(t, err)
	sc := &scProcessor{shardCoordinator: coord, argsParser: NewArgumentParser(), esdtTransferParser: parser}
	parts := []string{core.BuiltInFunctionMultiESDTNFTTransfer, "02", hex.EncodeToString([]byte("COIN-abcdef")), "00", "05", hex.EncodeToString([]byte("ART-abcdef")), "01", "01"}
	want := strings.Join(parts, "@")
	withCall := want + "@" + hex.EncodeToString([]byte("ordinaryCallback")) + "@0a"
	result, ok := sc.isCrossShardESDTTransfer(sender, recipient, []byte(withCall))
	require.True(t, ok)
	require.Equal(t, want, result)
	for _, raw := range []string{"ESDTTransfer@nothex@01", "unknownFunction@01@02"} {
		got, ok := sc.isCrossShardESDTTransfer(sender, recipient, []byte(raw))
		require.False(t, ok)
		require.Empty(t, got)
	}
}

func TestDep2StandardOutputNonceAndConservation(t *testing.T) {
	recipient := bytes.Repeat([]byte{2}, 32)
	for _, tc := range []struct {
		name    string
		nonce   uint64
		payment int64
		want    error
		saves   int
	}{
		{"stale nonce", 2, 0, process.ErrWrongNonceInVMOutput, 0},
		{"inconsistent payment without output", 3, 5, process.ErrOverallBalanceChangeFromSC, 1},
		{"unchanged balance and nonce", 3, 0, nil, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := createAccount(recipient)
			a.IncreaseNonce(3)
			require.NoError(t, a.AddToBalance(big.NewInt(15)))
			saves := 0
			args := createMockSmartContractProcessorArguments()
			args.ShardCoordinator = &mock.CoordinatorStub{ComputeIdCalled: func([]byte) uint32 { return 0 }}
			args.AccountsDB = &stateMock.AccountsStub{LoadAccountCalled: func(addr []byte) (vmcommon.AccountHandler, error) {
				require.Equal(t, recipient, addr)
				return a, nil
			}, SaveAccountCalled: func(acc vmcommon.AccountHandler) error { require.Same(t, a, acc); saves++; return nil }}
			sc, err := NewSmartContractProcessor(args)
			require.NoError(t, err)
			tx := &transaction.Transaction{Value: big.NewInt(tc.payment), RcvAddr: recipient}
			callback, results, err := sc.processSCOutputAccounts(&vmcommon.VMInput{}, &vmcommon.VMOutput{}, []*vmcommon.OutputAccount{{Address: recipient, Nonce: tc.nonce}}, tx, []byte("ordinary"))
			require.ErrorIs(t, err, tc.want)
			require.False(t, callback)
			require.Empty(t, results)
			require.Equal(t, tc.saves, saves)
			require.Equal(t, uint64(3), a.GetNonce())
			require.Equal(t, big.NewInt(15), a.GetBalance())
		})
	}
}

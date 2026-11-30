package processorV2

import (
	"crypto/sha256"
	"encoding/json"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/hashingMocks"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

func TestQualSP218Z4OrdinaryTransferParserAdapter(t *testing.T) {
	expected := &vmcommon.ParsedESDTTransfers{}
	p := &scProcessor{argsParser: smartContract.NewArgumentParser(), esdtTransferParser: &testscommon.ESDTTransferParserStub{ParseESDTTransfersCalled: func(a, b []byte, f string, as [][]byte) (*vmcommon.ParsedESDTTransfers, error) {
		require.Equal(t, []byte("sender"), a)
		require.Equal(t, []byte("receiver"), b)
		require.Equal(t, "sample", f)
		require.Equal(t, [][]byte{[]byte("abc")}, as)
		return expected, nil
	}}}
	got, err := p.getESDTParsedTransfers([]byte("sender"), []byte("receiver"), []byte("sample@616263"))
	require.NoError(t, err)
	require.Same(t, expected, got)
}
func TestQualSP218Z4OrdinaryHashAndCounterMetadata(t *testing.T) {
	p := &scProcessor{marshalizer: &mock.MarshalizerMock{}, hasher: &hashingMocks.HasherMock{}, blockChainHook: &testscommon.BlockChainHookStub{GetCounterValuesCalled: func() map[string]uint64 { return map[string]uint64{"z": 2, "a": 1} }}}
	require.Equal(t, "a: 1, z: 2", p.getBlockchainHookCountersString())
	model := &transaction.Transaction{Nonce: 4, Data: []byte("sample")}
	encoded, err := json.Marshal(model)
	require.NoError(t, err)
	sum := sha256.Sum256(encoded)
	require.Equal(t, sum[:], p.computeTxHashUnsafe(model))
}

func TestQualSP218Z4OrdinaryProcessorReference(t *testing.T) {
	args := createMockSmartContractProcessorArguments()
	p, err := NewSmartContractProcessorV2(args)
	require.NoError(t, err)
	require.Same(t, args.ScrForwarder, p.GetScrForwarder())
}

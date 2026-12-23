package processorV2

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/block/postprocess"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/testscommon"
	orderStub "github.com/multiversx/mx-chain-go/testscommon/common"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	storageStub "github.com/multiversx/mx-chain-go/testscommon/storage"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// TestQualY16R1NativeReceiptMembershipVector freezes a *synthetic* native
// SCR -> miniblock -> V3 execution-result/header membership vector. It does
// not claim AR-01 finality or select the still-open R-2 physical carrier.
func TestQualY16R1NativeReceiptMembershipVector(t *testing.T) {
	codec, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	source, destination := bytes.Repeat([]byte{0x11}, 32), bytes.Repeat([]byte{0x22}, 32)
	source[31], destination[31] = 0, 1
	original := &transaction.Transaction{Nonce: 7, SndAddr: source, RcvAddr: destination,
		Value: big.NewInt(0), GasPrice: 1000000000, GasLimit: 250000}
	originalHash, err := core.CalculateHash(codec, hasher, original)
	require.NoError(t, err)
	executed := &block.HeaderV3{ShardID: 1, Nonce: 12, Round: 19, Epoch: 3, ChainID: []byte("y16-synthetic")}
	executedHash, err := core.CalculateHash(codec, hasher, executed)
	require.NoError(t, err)
	require.Equal(t, "14fc0961d84e2fd40c783840f481a05c159686e956f83fbe48ea8e9a9bccf370", hex.EncodeToString(executedHash))
	executionIdentity := binary.BigEndian.AppendUint32(nil, 1)
	executionIdentity = binary.BigEndian.AppendUint32(executionIdentity, 3)
	executionIdentity = binary.BigEndian.AppendUint64(executionIdentity, 12)
	executionIdentity = binary.BigEndian.AppendUint64(executionIdentity, 19)
	// The processor's actual base-SCR constructor sets native nonce, value,
	// addresses, source relation, payer and call type. Data is the experimental
	// five-field receipt frame; no self-hash is present in it.
	scr := createBaseSCR(&vmcommon.OutputAccount{Address: source, Nonce: 8}, original, originalHash, 0)
	scr.Data = []byte("DRWASettlementReceipt@01@" + hex.EncodeToString(bytes.Repeat([]byte{0x33}, 32)) +
		"@" + hex.EncodeToString(bytes.Repeat([]byte{0x44}, 32)) +
		"@" + hex.EncodeToString(executionIdentity) + "@534554544c4544")
	scr.GasLimit = 70000
	raw, err := codec.Marshal(scr)
	require.NoError(t, err)
	scrHash, err := core.CalculateHash(codec, hasher, scr)
	require.NoError(t, err)
	require.Equal(t, "76a9c33ed1566ca247760a7dace0b17a63b1744529fa59af41e7d4d963c28283", hex.EncodeToString(scrHash))
	require.Equal(t, hasher.Compute(string(raw)), scrHash)

	args := createMockSmartContractProcessorArguments()
	coordinator := &testscommon.ShardsCoordinatorMock{NoShards: 2, CurrentShard: 1,
		ComputeIdCalled: func(address []byte) uint32 { return uint32(address[31]) }}
	forwarder, err := postprocess.NewIntermediateResultsProcessor(postprocess.ArgsNewIntermediateResultsProcessor{
		Hasher: hasher, Marshalizer: codec, Coordinator: coordinator, PubkeyConv: args.PubkeyConv,
		Store: &storageStub.ChainStorerStub{}, BlockType: block.SmartContractResultBlock,
		CurrTxs: &mock.TxForCurrentBlockStub{}, EconomicsFee: args.EconomicsFee,
		EnableEpochsHandler:     enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.KeepExecOrderOnCreatedSCRsFlag),
		TxExecutionOrderHandler: &orderStub.TxExecutionOrderHandlerStub{},
	})
	require.NoError(t, err)
	require.NoError(t, forwarder.AddIntermediateTransactions([]data.TransactionHandler{scr}, originalHash))
	minis := forwarder.CreateAllInterMiniBlocks()
	require.Len(t, minis, 1)
	mini := minis[0]
	require.Equal(t, uint32(1), mini.SenderShardID)
	require.Equal(t, uint32(0), mini.ReceiverShardID)
	require.Equal(t, [][]byte{scrHash}, mini.TxHashes)
	miniHash, err := core.CalculateHash(codec, hasher, mini)
	require.NoError(t, err)
	require.Equal(t, "4d94dfb9e0feaa11a47afce91f948b7653e9258a178f43d8580d8b67dfcf7ddd", hex.EncodeToString(miniHash))
	descriptor := block.MiniBlockHeader{Hash: miniHash, TxCount: 1, Type: block.SmartContractResultBlock,
		SenderShardID: 1, ReceiverShardID: 0}
	// V3 authenticates the miniblock descriptor through its execution result
	// in the carrying header. This is not a Merkle-path header-root scheme.
	carrying := &block.HeaderV3{ShardID: 1, Nonce: 13, Round: 20, Epoch: 3,
		ChainID: []byte("y16-synthetic"), ExecutionResults: []*block.ExecutionResult{{
			BaseExecutionResult: &block.BaseExecutionResult{HeaderHash: executedHash, HeaderNonce: 12,
				HeaderRound: 19, HeaderEpoch: 3, RootHash: hasher.Compute("synthetic executed root")},
			MiniBlockHeaders: []block.MiniBlockHeader{descriptor},
		}}}
	carryingHash, err := core.CalculateHash(codec, hasher, carrying)
	require.NoError(t, err)
	require.Equal(t, "5563adff153d328c39c1c31ac30086b024bd99deeb79a1c8cf3bf67b7a836faa", hex.EncodeToString(carryingHash))
	// The trusted carrying-header hash is the synthetic witness anchor. A
	// separate AR-01 test must prove S/H/M/B and canonical finality.
	verify := func(candidate []byte, witnessMiniHash, witnessHeaderHash []byte) bool {
		var candidateSCR smartContractResult.SmartContractResult
		if codec.Unmarshal(&candidateSCR, candidate) != nil {
			return false
		}
		canonical, marshalErr := codec.Marshal(&candidateSCR)
		if marshalErr != nil || !bytes.Equal(canonical, candidate) {
			return false
		}
		var decoded block.HeaderV3
		headerBytes, marshalErr := codec.Marshal(carrying)
		if marshalErr != nil || decoded.Unmarshal(headerBytes) != nil {
			return false
		}
		computedHeaderHash, hashErr := core.CalculateHash(codec, hasher, &decoded)
		if hashErr != nil || !bytes.Equal(computedHeaderHash, witnessHeaderHash) {
			return false
		}
		mbHeader := process.GetMiniBlockHeaderWithHash(&decoded, witnessMiniHash)
		if mbHeader == nil {
			return false
		}
		computedMiniHash, hashErr := core.CalculateHash(codec, hasher, mini)
		if hashErr != nil || !bytes.Equal(computedMiniHash, mbHeader.GetHash()) {
			return false
		}
		candidateHash, hashErr := core.CalculateHash(codec, hasher, &candidateSCR)
		if hashErr != nil {
			return false
		}
		return bytes.Equal(candidateHash, mini.TxHashes[0])
	}
	require.True(t, verify(raw, miniHash, carryingHash))
	changed := bytes.Clone(raw)
	changed[len(changed)-1] ^= 1
	require.False(t, verify(changed, miniHash, carryingHash))
	wrongMini := bytes.Clone(miniHash)
	wrongMini[0] ^= 1
	require.False(t, verify(raw, wrongMini, carryingHash))
	wrongHeader := bytes.Clone(carryingHash)
	wrongHeader[0] ^= 1
	require.False(t, verify(raw, miniHash, wrongHeader))
	t.Logf("Y16_R1_SCR_BYTES=%x", raw)
	t.Logf("Y16_R1_SCR_HASH=%x", scrHash)
	t.Logf("Y16_R1_EXECUTED_HEADER_BYTES=%x", mustY16Marshal(t, codec, executed))
	t.Logf("Y16_R1_EXECUTED_HEADER_HASH=%x", executedHash)
	t.Logf("Y16_R1_MINIBLOCK_BYTES=%x", mustY16Marshal(t, codec, mini))
	t.Logf("Y16_R1_MINIBLOCK_HASH=%x", miniHash)
	t.Logf("Y16_R1_CARRYING_HEADER_BYTES=%x", mustY16Marshal(t, codec, carrying))
	t.Logf("Y16_R1_CARRYING_HEADER_HASH=%x", carryingHash)
	t.Log("Y16_R1_WITNESS=V3 execution result 0; miniblock header 0; transaction hash 0")
}

func mustY16Marshal(t *testing.T, codec *marshal.GogoProtoMarshalizer, value interface{}) []byte {
	t.Helper()
	raw, err := codec.Marshal(value)
	require.NoError(t, err)
	return raw
}

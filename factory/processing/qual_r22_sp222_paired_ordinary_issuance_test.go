package processing

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/esdt"
	"github.com/multiversx/mx-chain-core-go/data/smartContractResult"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/process/coordinator"
	"github.com/multiversx/mx-chain-go/process/factory/containers"
	processMock "github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	"github.com/multiversx/mx-chain-go/process/smartContract/processorV2"
	"github.com/multiversx/mx-chain-go/process/smartContract/scrCommon"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
	"github.com/multiversx/mx-chain-go/txcache"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/multiversx/mx-chain-vm-common-go/parsers"
	"github.com/stretchr/testify/require"
)

// The existing paired native metachain test emits its own exact native
// forwarder byte transcript. Consume the unique actual ordinary initial
// supply SCR from that same run, never from the other tree's output.
func TestQualR22SP222PairedOrdinaryIssuance(t *testing.T) {
	if os.Getenv("R22_JOIN_META_OUTPUT") == "" {
		t.Setenv("R22_JOIN_META_OUTPUT", filepath.Join(t.TempDir(), "ordinary-issue.json"))
	}
	if os.Getenv("R22_JOIN_META_INPUT") == "" {
		t.Setenv("R22_JOIN_META_INPUT", filepath.Join(t.TempDir(), "ordinary-issue-input.json"))
	}
	r22MetaRunLifecycle(t, 0)
	r22A3ConsumeOwnResult(t)
}

func r22A3NativeShard(t *testing.T) (*qualSP222Shard, func()) {
	t.Helper()
	n := qualSP222ShardNode(t, true)
	require.NotNil(t, n.handler)
	require.NoError(t, n.pcf.drwaConfigurationCandidate.CheckEnforcedBlock(12, 440))
	require.NoError(t, n.handler.BeginExecution())
	return n, func() { require.NoError(t, n.handler.Committed()) }
}

type r22A3ReceiverTranscript struct {
	SCR, BeforeRoot, ProcessedRoot, CommittedRoot, Token, TokenRecord []byte
	BeforeJournal, AfterJournal                                       int
	BeforeBalance, AfterBalance                                       int64
	Code                                                              string
	Events                                                            [][]byte
}

func r22A3ConsumeOwnResult(t *testing.T) {
	t.Helper()
	mar := &marshal.GogoProtoMarshalizer{}
	raw, err := os.ReadFile(os.Getenv("R22_JOIN_META_OUTPUT"))
	require.NoError(t, err)
	var meta r22MetaJoinOutput
	require.NoError(t, json.Unmarshal(raw, &meta))
	var supply *smartContractResult.SmartContractResult
	var sourceBytes []byte
	for _, eventRaw := range meta.NativeEvents {
		var event struct {
			Kind    string
			Payload json.RawMessage
		}
		require.NoError(t, json.Unmarshal(eventRaw, &event))
		if event.Kind != "forwarder" {
			continue
		}
		var records [][]byte
		require.NoError(t, json.Unmarshal(event.Payload, &records))
		for _, record := range records {
			scr := &smartContractResult.SmartContractResult{}
			require.NoError(t, mar.Unmarshal(scr, record))
			if !bytes.Equal(scr.SndAddr, core.ESDTSCAddress) || !bytes.HasPrefix(scr.Data, []byte(core.BuiltInFunctionESDTTransfer+"@")) {
				continue
			}
			require.Nil(t, supply, "exactly one native ordinary initial supply result")
			supply, sourceBytes = scr, bytes.Clone(record)
		}
	}
	require.NotNil(t, supply)
	require.NotEmpty(t, sourceBytes)
	fields := strings.Split(string(supply.Data), "@")
	require.Len(t, fields, 3)
	token, err := hex.DecodeString(fields[1])
	require.NoError(t, err)
	require.Equal(t, meta.Token, string(token))
	quantity, ok := new(big.Int).SetString(fields[2], 16)
	require.True(t, ok)
	require.Equal(t, big.NewInt(1000), quantity)
	inputRaw, err := os.ReadFile(os.Getenv("R22_JOIN_META_INPUT"))
	require.NoError(t, err)
	var input r22MetaJoinInput
	require.NoError(t, json.Unmarshal(inputRaw, &input))
	tx := &transaction.Transaction{}
	require.NoError(t, mar.Unmarshal(tx, input.Transaction))
	require.Equal(t, core.ESDTSCAddress, tx.RcvAddr)
	require.Equal(t, tx.SndAddr, supply.RcvAddr)
	require.Len(t, supply.RcvAddr, 32)
	require.NotNil(t, supply.Value)
	require.Zero(t, supply.Value.Sign())
	roundTrip, err := mar.Marshal(supply)
	require.NoError(t, err)
	require.Equal(t, sourceBytes, roundTrip)

	n, finish := r22A3NativeShard(t)
	before, err := n.store.RootHash()
	require.NoError(t, err)
	beforeBalance := n.balance(t, supply.RcvAddr, string(token))
	require.Zero(t, beforeBalance)
	require.Zero(t, n.store.JournalLen())
	transcript := r22A3ReceiverTranscript{
		SCR: sourceBytes, BeforeRoot: before, Token: token,
		BeforeJournal: n.store.JournalLen(), BeforeBalance: beforeBalance,
	}
	var observedKinds []string
	record := func(kind string, hash []byte, payload interface{}) {
		t.Helper()
		value, e := json.Marshal(struct {
			Kind    string
			Hash    []byte
			Payload interface{}
		}{kind, hash, payload})
		require.NoError(t, e)
		transcript.Events = append(transcript.Events, value)
		observedKinds = append(observedKinds, kind)
	}
	shards := n.pcf.bootstrapComponents.ShardCoordinator()
	converter := testscommon.NewPubkeyConverterMock(32)
	flags := qualLanetP43Flags()
	parser, err := parsers.NewESDTTransferParser(mar)
	require.NoError(t, err)
	kinds, err := coordinator.NewTxTypeHandler(coordinator.ArgNewTxTypeHandler{
		PubkeyConverter: converter, ShardCoordinator: shards, BuiltInFunctions: n.builtIns,
		ArgumentParser: parsers.NewCallArgsParser(), ESDTTransferParser: parser, EnableEpochsHandler: flags,
	})
	require.NoError(t, err)
	forwarder := &processMock.IntermediateTransactionHandlerMock{AddIntermediateTransactionsCalled: func(txs []data.TransactionHandler, hash []byte) error {
		encoded := make([][]byte, len(txs))
		for i, tx := range txs {
			var e error
			encoded[i], e = mar.Marshal(tx)
			require.NoError(t, e)
		}
		record("forwarder", hash, encoded)
		return nil
	}}
	logs := &processMock.TxLogsProcessorStub{SaveLogCalled: func(hash []byte, _ data.TransactionHandler, entries []*vmcommon.LogEntry) error {
		record("log", hash, entries)
		return nil
	}}
	feeObserver := &processMock.FeeAccumulatorStub{ProcessTransactionFeeCalled: func(cost, developer *big.Int, hash []byte) {
		record("fee", hash, []*big.Int{cost, developer})
	}}
	gasObserver := &testscommon.GasHandlerStub{SetGasRefundedCalled: func(gas uint64, hash []byte) { record("refund", hash, gas) }}
	fees := &economicsmocks.EconomicsHandlerMock{
		ComputeTxFeeCalled: func(tx data.TransactionWithFeeHandler) *big.Int {
			return core.SafeMul(tx.GetGasLimit(), tx.GetGasPrice())
		},
		ComputeFeeForProcessingCalled: func(tx data.TransactionWithFeeHandler, gas uint64) *big.Int {
			return core.SafeMul(tx.GetGasPrice(), gas)
		},
		ComputeGasLimitCalled:     func(data.TransactionWithFeeHandler) uint64 { return 1 },
		MaxGasLimitPerBlockCalled: func(uint32) uint64 { return 1 << 40 },
		MaxGasLimitPerTxCalled:    func() uint64 { return 1 << 40 },
	}
	contracts, err := processorV2.NewSmartContractProcessorV2(scrCommon.ArgsNewSmartContractProcessor{
		VmContainer: containers.NewVirtualMachinesContainer(), ArgsParser: smartContract.NewArgumentParser(), Hasher: blake2b.NewBlake2b(), Marshalizer: mar,
		AccountsDB: n.store, BlockChainHook: n.hook, BuiltInFunctions: n.builtIns,
		PubkeyConv: converter, ShardCoordinator: shards, ScrForwarder: forwarder, BadTxForwarder: forwarder,
		TxFeeHandler: feeObserver, TxLogsProcessor: logs, EconomicsFee: fees,
		TxTypeHandler: kinds, GasHandler: gasObserver, EnableEpochsHandler: flags,
		EnableRoundsHandler: &testscommon.EnableRoundsHandlerStub{},
		GasSchedule:         n.pcf.gasSchedule, WasmVMChangeLocker: &sync.RWMutex{}, VMOutputCacher: txcache.NewDisabledCache(),
	})
	require.NoError(t, err)
	code, err := contracts.ProcessSmartContractResult(supply)
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	require.Equal(t, []string{"forwarder", "log", "fee", "refund"}, observedKinds)
	transcript.Code = code.String()
	transcript.AfterBalance = n.balance(t, supply.RcvAddr, string(token))
	require.Equal(t, int64(1000), transcript.AfterBalance)
	receiver, err := n.store.GetExistingAccount(supply.RcvAddr)
	require.NoError(t, err)
	transcript.TokenRecord, _, err = receiver.(state.UserAccountHandler).RetrieveValue(qualSP225TokenKey(string(token)))
	require.NoError(t, err)
	require.NotEmpty(t, transcript.TokenRecord)
	nativeToken := &esdt.ESDigitalToken{}
	require.NoError(t, mar.Unmarshal(nativeToken, transcript.TokenRecord))
	require.Equal(t, uint32(core.Fungible), nativeToken.Type)
	require.Equal(t, big.NewInt(1000), nativeToken.Value)
	transcript.ProcessedRoot, err = n.store.RootHash()
	require.NoError(t, err)
	require.NotEqual(t, before, transcript.ProcessedRoot)
	require.Positive(t, n.store.JournalLen())
	transcript.CommittedRoot, err = n.store.Commit()
	require.NoError(t, err)
	finish()
	require.Equal(t, transcript.ProcessedRoot, transcript.CommittedRoot)
	transcript.AfterJournal = n.store.JournalLen()
	require.Zero(t, transcript.AfterJournal)
	r22MetaWrite(t, "R22_A3_RECEIVER_OUTPUT", transcript)
}

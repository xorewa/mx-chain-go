package integrationTests

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"sort"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/versioning"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	crypto "github.com/multiversx/mx-chain-crypto-go"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/smartContract"
	txowner "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/stretchr/testify/require"
)

// R57 independent baseline: only native serialization bytes are hashed.
// Do not sort body or miniblock order. Only sort inherently unordered maps.
type oracleR57Digest struct {
	Bytes  int    `json:"bytes"`
	SHA256 string `json:"sha256"`
}

func oracleR57Bytes(raw []byte) oracleR57Digest {
	h := sha256.Sum256(raw)
	return oracleR57Digest{len(raw), hex.EncodeToString(h[:])}
}
func oracleR57Object(t *testing.T, v interface{}) oracleR57Digest {
	t.Helper()
	raw, err := TestMarshalizer.Marshal(v)
	require.NoError(t, err)
	return oracleR57Bytes(raw)
}

type oracleR57Item struct {
	Hash  string          `json:"hash"`
	Value oracleR57Digest `json:"value"`
}
type oracleR57MiniBlock struct {
	Type             string `json:"type"`
	Sender, Receiver uint32
	Hashes           []string
	Bytes            oracleR57Digest
}

func oracleR57Mini(t *testing.T, mb *block.MiniBlock) oracleR57MiniBlock {
	m := oracleR57MiniBlock{Type: mb.Type.String(), Sender: mb.SenderShardID, Receiver: mb.ReceiverShardID, Bytes: oracleR57Object(t, mb)}
	for _, hash := range mb.TxHashes {
		m.Hashes = append(m.Hashes, hex.EncodeToString(hash))
	}
	return m
}

type oracleR57Block struct {
	ExecutedMiniBlocks, ReceiptMiniBlocks      []oracleR57MiniBlock
	Accounts                                   []string
	Capacity, CapacityFactor                   uint64
	Case                                       string
	Shard                                      uint32
	Input                                      []oracleR57Item
	Header, Body, Execution, Root, ReceiptHash oracleR57Digest
	MiniBlocks                                 []oracleR57MiniBlock
	Intermediate, Logs                         []oracleR57Item
	FeeBytes, DeveloperFeeBytes                oracleR57Digest
	AccumulatedFees, DeveloperFees             string
	Gas                                        uint64
	Selected, Unselected                       []string
}

// Deterministic in-memory test-only wallets; never used outside the fixture.
func oracleR57Account(t *testing.T, i byte, shard byte) (crypto.PrivateKey, []byte) {
	t.Helper()
	for j := 0; j < 256; j++ {
		seed := sha256.Sum256([]byte(fmt.Sprintf("R57 ordinary shard wallet %d/%d/%d", i, shard, j)))
		key, err := TestKeyGenForAccounts.PrivateKeyFromByteArray(seed[:])
		require.NoError(t, err)
		a, err := key.GeneratePublic().ToByteArray()
		require.NoError(t, err)
		if a[31]&1 == shard && !core.IsSmartContractAddress(a) && !core.IsSystemAccountAddress(a) {
			return key, a
		}
	}
	t.Fatal("fixture address construction failed")
	return nil, nil
}
func oracleR57Address(t *testing.T, i byte, shard byte) []byte {
	t.Helper()
	_, a := oracleR57Account(t, i, shard)
	return a
}
func oracleR57Sign(t *testing.T, n *TestProcessorNode, tx *transaction.Transaction) {
	t.Helper()
	message, err := tx.GetDataForSigning(TestAddressPubkeyConverter, TestTxSignMarshalizer, TestTxSignHasher)
	require.NoError(t, err)
	for i := byte(1); i <= 10; i++ {
		key, a := oracleR57Account(t, i, 0)
		if bytes.Equal(a, tx.SndAddr) {
			tx.Signature, err = TestSingleSigner.Sign(key, message)
			require.NoError(t, err)
		}
		if bytes.Equal(a, tx.RelayerAddr) {
			tx.RelayerSignature, err = TestSingleSigner.Sign(key, message)
			require.NoError(t, err)
		}
	}
	raw := mustOracleR57Marshal(t, tx)
	intercepted, err := txowner.NewInterceptedTransaction(raw, TestMarshalizer, TestTxSignMarshalizer,
		TestHasher, TestKeyGenForAccounts, TestSingleSigner, TestAddressPubkeyConverter, n.ShardCoordinator,
		n.EconomicsData, &testscommon.WhiteListHandlerStub{}, smartContract.NewArgumentParser(), ChainID,
		n.EnableEpochsHandler.IsFlagEnabled(common.TransactionSignedWithTxHashFlag), TestTxSignHasher,
		versioning.NewTxVersionChecker(core.InitialVersionOfTransaction), n.EnableEpochsHandler)
	require.NoError(t, err)
	require.NoError(t, intercepted.CheckValidity())
	require.False(t, intercepted.RequiresDRWANativeValidationReceipt())
}
func oracleR57Node(t *testing.T, capacity uint64) *TestProcessorNode {
	t.Helper()
	epochs := CreateEnableEpochsConfig()
	epochs.SupernovaEnableEpoch = 0
	epochs.AndromedaEnableEpoch = 0
	epochs.RelayedTransactionsV3EnableEpoch = 0
	epochs.FixRelayedBaseCostEnableEpoch = 0
	epochs.RelayedTransactionsV3FixESDTTransferEnableEpoch = 0
	rounds := GetDefaultRoundsConfig()
	rounds.RoundActivations["SupernovaEnableRound"] = config.ActivationRoundByName{Round: "0"}
	econ := createDefaultEconomicsConfig()
	if capacity > 0 {
		for i := range econ.FeeSettings.GasLimitSettings {
			g := &econ.FeeSettings.GasLimitSettings[i]
			g.MaxGasLimitPerBlock = fmt.Sprint(capacity)
			g.MaxGasLimitPerMiniBlock = fmt.Sprint(capacity)
			g.MaxGasLimitPerTx = fmt.Sprint(capacity)
		}
	}
	n := NewTestProcessorNode(ArgTestProcessorNode{EconomicsConfig: econ, MaxShards: 2, NodeShardId: 0, TxSignPrivKeyShardId: 0, EpochsConfig: &epochs, RoundsConfig: &rounds})
	t.Cleanup(n.Close)
	// Explicit synthetic initial state; no generated wallet public identity is
	// used in inputs. Genesis and the execution tracker bind exactly this trie.
	for i := byte(1); i <= 10; i++ {
		a, err := n.AccntState.LoadAccount(oracleR57Address(t, i, 0))
		require.NoError(t, err)
		require.NoError(t, a.(state.UserAccountHandler).AddToBalance(big.NewInt(10_000_000_000)))
		require.NoError(t, n.AccntState.SaveAccount(a))
	}
	root, err := n.AccntState.Commit()
	require.NoError(t, err)
	gen := CreateSimpleGenesisBlock(0, root)
	hash := TestHasher.Compute(string(mustOracleR57Marshal(t, gen)))
	require.NoError(t, n.BlockChain.SetGenesisHeader(gen))
	n.BlockChain.SetGenesisHeaderHash(hash)
	require.NoError(t, n.BlockChain.SetCurrentBlockHeaderAndRootHash(gen, root))
	n.BlockChain.SetCurrentBlockHeaderHash(hash)
	n.BlockChain.SetLastExecutionInfo(gen, &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{HeaderHash: hash, RootHash: root}, AccumulatedFees: big.NewInt(0), DeveloperFees: big.NewInt(0)})
	n.BlockChain.SetFinalBlockInfo(0, hash, root)
	n.DataPool.Transactions().ResetTracker()
	require.NoError(t, n.DataPool.Transactions().OnExecutedBlock(gen, root))
	return n
}
func mustOracleR57Marshal(t *testing.T, v interface{}) []byte {
	t.Helper()
	raw, err := TestMarshalizer.Marshal(v)
	require.NoError(t, err)
	return raw
}
func oracleR57Tx(sender, recipient []byte, nonce, gas uint64) *transaction.Transaction {
	return &transaction.Transaction{Nonce: nonce, Value: big.NewInt(13), SndAddr: sender, RcvAddr: recipient, GasPrice: MinTxGasPrice, GasLimit: gas, ChainID: bytes.Clone(ChainID), Version: 2}
}

func oracleR57Run(t *testing.T, name string, txs []*transaction.Transaction, capacity uint64) oracleR57Block {
	t.Helper()
	n := oracleR57Node(t, capacity)
	obs := oracleR57Block{Case: name, Shard: 0}
	for _, tx := range txs {
		oracleR57Sign(t, n, tx)
		raw := mustOracleR57Marshal(t, tx)
		hash := TestHasher.Compute(string(raw))
		obs.Input = append(obs.Input, oracleR57Item{hex.EncodeToString(hash), oracleR57Bytes(raw)})
		n.DataPool.Transactions().AddData(hash, tx, tx.Size(), process.ShardCacherIdentifier(0, n.ShardCoordinator.ComputeId(tx.RcvAddr)))
	}
	h := &block.HeaderV3{Nonce: 1, Round: 1, ShardID: 0, Epoch: 0, PrevHash: n.BlockChain.GetCurrentBlockHeaderHash(), PrevRandSeed: n.BlockChain.GetCurrentBlockHeader().GetRandSeed(), RandSeed: []byte("detached-fixed-random-seed"), ChainID: bytes.Clone(ChainID), SoftwareVersion: bytes.Clone(SoftwareVersion), TimestampMs: 5000}
	header, body, err := n.BlockProcessor.CreateBlockProposal(h, func() bool { return true })
	require.NoError(t, err)
	require.NoError(t, n.BlockProcessor.VerifyBlockProposal(header, body, func() time.Duration { return 10 * time.Second }))
	obs.Header = oracleR57Object(t, header)
	obs.Body = oracleR57Object(t, body)
	actual := body.(*block.Body)
	selected := map[string]bool{}
	for _, mb := range actual.MiniBlocks {
		m := oracleR57MiniBlock{Type: mb.Type.String(), Sender: mb.SenderShardID, Receiver: mb.ReceiverShardID, Bytes: oracleR57Object(t, mb)}
		for _, hash := range mb.TxHashes {
			key := hex.EncodeToString(hash)
			m.Hashes = append(m.Hashes, key)
			obs.Selected = append(obs.Selected, key)
			selected[key] = true
		}
		obs.MiniBlocks = append(obs.MiniBlocks, m)
	}
	for _, in := range obs.Input {
		if !selected[in.Hash] {
			obs.Unselected = append(obs.Unselected, in.Hash)
		}
	}
	require.NotEmpty(t, obs.Selected, "oracle must actually process a transaction")
	hash := TestHasher.Compute(string(mustOracleR57Marshal(t, header)))
	result, err := n.BlockProcessor.ProcessBlockProposal(header, hash, body)
	require.NoError(t, err)
	obs.Execution = oracleR57Object(t, result)
	receipt, err := n.TxCoordinator.CreateReceiptsHash()
	require.NoError(t, err)
	obs.ReceiptHash = oracleR57Bytes(receipt)
	obs.AccumulatedFees = n.FeeAccumulator.GetAccumulatedFees().String()
	obs.DeveloperFees = n.FeeAccumulator.GetDeveloperFees().String()
	obs.FeeBytes = oracleR57Bytes(n.FeeAccumulator.GetAccumulatedFees().Bytes())
	obs.DeveloperFeeBytes = oracleR57Bytes(n.FeeAccumulator.GetDeveloperFees().Bytes())
	for _, log := range n.TxCoordinator.GetAllCurrentLogs() {
		obs.Logs = append(obs.Logs, oracleR57Item{hex.EncodeToString([]byte(log.GetTxHash())), oracleR57Object(t, log.GetLogHandler())})
	}
	obs.Gas = result.GetGasUsed()
	for _, mb := range n.TxCoordinator.GetCreatedMiniBlocksFromMe() {
		obs.ExecutedMiniBlocks = append(obs.ExecutedMiniBlocks, oracleR57Mini(t, mb))
	}
	for _, mb := range n.TxCoordinator.GetCreatedInShardMiniBlocks() {
		obs.ReceiptMiniBlocks = append(obs.ReceiptMiniBlocks, oracleR57Mini(t, mb))
	}
	obs.Capacity = capacity
	if capacity == 0 {
		obs.Capacity = MaxGasLimitPerBlock
	}
	obs.CapacityFactor = 200
	for _, tx := range txs {
		for _, address := range [][]byte{tx.SndAddr, tx.RcvAddr, tx.RelayerAddr} {
			if len(address) == 0 || n.ShardCoordinator.ComputeId(address) != 0 {
				continue
			}
			acc, err := n.AccntState.GetExistingAccount(address)
			require.NoError(t, err)
			a := acc.(state.UserAccountHandler)
			obs.Accounts = append(obs.Accounts, fmt.Sprintf("%x:%d:%s", address, a.GetNonce(), a.GetBalance()))
		}
	}
	sort.Strings(obs.Accounts)
	for kind, items := range n.TxCoordinator.GetAllIntermediateTxs() {
		for key, v := range items {
			obs.Intermediate = append(obs.Intermediate, oracleR57Item{fmt.Sprintf("%d:%x", kind, []byte(key)), oracleR57Object(t, v)})
		}
	}
	sort.Slice(obs.Intermediate, func(i, j int) bool { return obs.Intermediate[i].Hash < obs.Intermediate[j].Hash })
	require.NoError(t, n.BlockProcessor.CommitBlockProposalState(header, hash))
	root, err := n.AccntState.RootHash()
	require.NoError(t, err)
	require.Equal(t, result.GetRootHash(), root)
	obs.Root = oracleR57Bytes(root)
	return obs
}
func TestR57OrdinaryByteOracle(t *testing.T) {
	txs := []*transaction.Transaction{oracleR57Tx(oracleR57Address(t, 1, 0), oracleR57Address(t, 8, 0), 0, 1000), oracleR57Tx(oracleR57Address(t, 2, 0), oracleR57Address(t, 9, 1), 0, 1000)}
	plain := oracleR57Run(t, "ordinary-local", txs[:1], 0)
	cross := oracleR57Run(t, "ordinary-cross-shard-source", txs, 0)
	require.Len(t, cross.Selected, 2)
	require.Equal(t, uint64(2000), cross.Gas)
	var outgoing bool
	for _, mb := range cross.ExecutedMiniBlocks {
		if mb.Sender == 0 && mb.Receiver == 1 && mb.Type == block.TxBlock.String() {
			outgoing = true
		}
	}
	require.True(t, outgoing, "native cross-shard outgoing miniblock")
	relay := oracleR57Tx(oracleR57Address(t, 3, 0), oracleR57Address(t, 9, 1), 0, 2000)
	relay.RelayerAddr = oracleR57Address(t, 4, 0)
	mixed := oracleR57Run(t, "ordinary-mixed-relayed-and-cross-shard", append(txs, relay), 0)
	require.Len(t, mixed.Selected, 3)
	require.Equal(t, uint64(4000), mixed.Gas)
	var pressure []*transaction.Transaction
	for i := uint64(0); i < 12; i++ {
		pressure = append(pressure, oracleR57Tx(oracleR57Address(t, byte(i%6+1), 0), oracleR57Address(t, 8, 0), i/6, 1000))
	}
	full := oracleR57Run(t, "ordinary-full-capacity", pressure, 5000)
	require.Len(t, full.Selected, 10)
	require.Len(t, full.Unselected, 2)
	require.Equal(t, uint64(10000), full.Gas)
	refund := oracleR57Run(t, "ordinary-refund-receipt", []*transaction.Transaction{oracleR57Tx(oracleR57Address(t, 1, 0), oracleR57Address(t, 8, 0), 0, 1500)}, 0)
	require.NotEmpty(t, refund.ReceiptMiniBlocks, "native refund receipt must be executed")
	require.Len(t, refund.Intermediate, 1)
	observations := []oracleR57Block{plain, cross, mixed, full, refund}
	raw, err := json.MarshalIndent(observations, "", "  ")
	require.NoError(t, err)
	raw = append(raw, '\n')
	if path := os.Getenv("R57_ORACLE_OUTPUT"); path != "" {
		require.NoError(t, os.WriteFile(path, raw, 0600))
	}
	t.Log(string(raw))
}

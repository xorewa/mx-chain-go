package block_test

import (
	"bytes"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process"
	blproc "github.com/multiversx/mx-chain-go/process/block"
	"github.com/multiversx/mx-chain-go/process/block/processedMb"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// R-8 M1 premise, block level (DESIGN_REVIEW_R3 C-2). The real metachain
// block processor (NewMetaProcessor, ProcessBlock) executes a block whose
// transaction processing reaches a write of the network-plane head or of an
// INITIAL minimum key on a classified store under the freeze installed after
// genesis.
//
// STAND-INS, stated plainly: no installed metachain operation writes these
// keys (writer census: only the genesis provisioning owner, which refuses a
// non-empty root), so no real transaction can be built that reaches the
// write. The transaction coordinator is the package's existing mock; its
// ProcessBlockTransaction runs a stand-in DRWA native operation inside the
// real RollbackContainment over a real frozen in-memory AccountsDB, and
// returns that operation's error as the metachain transaction processing
// would. The header, chain and pools are the cMeta01 harness of this package.
//
// Expected: ProcessBlock fails with state.ErrDRWANetworkPlaneHead in the
// chain, the frozen store keeps its root and an empty journal; the same
// harness with an ordinary system-account write processes the block.
func TestQualClaudeR8MetaBlockWritingFrozenPlaneKeyFails(t *testing.T) {
	for _, key := range []string{
		common.DRWANetworkPlaneHeadKey,
		common.DRWAGenesisPlaneStateKey,
		common.DRWAMinimumProfileKey,
		common.DRWAMaxEverRegulatedTokensKey,
		common.DRWARegistryProofBytesKey,
		"ordinary-system-fixture",
	} {
		t.Run(key, func(t *testing.T) {
			meta := integrationtests.CreateInMemoryShardAccountsDB()
			t.Cleanup(func() { require.NoError(t, meta.Close()) })
			genesis, err := meta.Commit()
			require.NoError(t, err)
			require.NoError(t, meta.EnforceDRWANetworkPlaneHead())
			operation := func() error {
				boundary, e := drwa.NewRollbackContainment(meta)
				if e != nil {
					return e
				}
				return boundary.Execute(func() (*vmcommon.VMOutput, error) {
					account, e := meta.LoadAccount(core.SystemAccountAddress)
					if e != nil {
						return nil, e
					}
					if e = account.(state.UserAccountHandler).SaveKeyValue([]byte(key), []byte("stand-in operation value")); e != nil {
						return nil, e
					}
					return &vmcommon.VMOutput{ReturnCode: vmcommon.Ok}, meta.SaveAccount(account)
				})
			}
			var events []string
			owner, _ := cMeta01Hook(&events, nil)
			mp := claudeR8MetaProcessor(t, &events, owner, operation)
			body, err := mp.(interface {
				CreateBlockBody(data.HeaderHandler, func() bool) (data.BodyHandler, error)
			}).CreateBlockBody(&block.MetaBlock{Round: 10}, func() bool { return true })
			require.NoError(t, err)
			header, err := mp.CreateNewHeader(10, 5)
			require.NoError(t, err)
			require.NoError(t, header.SetRound(1))
			require.NoError(t, header.SetNonce(1))
			require.NoError(t, header.SetPrevHash([]byte("hash1")))
			require.NoError(t, header.SetAccumulatedFees(big.NewInt(0)))
			events = nil
			err = mp.ProcessBlock(header, body, func() time.Duration { return time.Second })
			require.Contains(t, events, "process")
			if key == "ordinary-system-fixture" {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, state.ErrDRWANetworkPlaneHead)
			root, err := meta.RootHash()
			require.NoError(t, err)
			require.Equal(t, genesis, root)
			require.Zero(t, meta.JournalLen())
		})
	}
}

func claudeR8MetaProcessor(t *testing.T, events *[]string, hook process.BlockChainHookWithAccountsAdapter,
	processTxs func() error) process.BlockProcessor {
	hash := []byte("hash1")
	hdrHash1Bytes := []byte("hdr_hash1")
	hdrHash2Bytes := []byte("hdr_hash2")
	hasher := &mock.HasherStub{ComputeCalled: func(string) []byte { return hash }}
	miniBlock := &block.MiniBlock{TxHashes: [][]byte{hash}}
	dPool := initDataPool()
	dPool.TransactionsCalled = func() dataRetriever.ShardedDataCacherNotifier { return testscommon.NewShardedDataStub() }
	dPool.HeadersCalled = func() dataRetriever.HeadersPool {
		return &mock.HeadersCacherStub{
			RegisterHandlerCalled: func(func(header data.HeaderHandler, key []byte)) {},
			GetHeaderByHashCalled: func(key []byte) (data.HeaderHandler, error) {
				if bytes.Equal(hdrHash1Bytes, key) {
					return &block.MetaBlock{PrevHash: hash, Nonce: 1, Round: 1, PrevRandSeed: []byte("roothash"),
						MiniBlockHeaders: []block.MiniBlockHeader{{Hash: hash, SenderShardID: 1}}}, nil
				}
				if bytes.Equal(hdrHash2Bytes, key) {
					return &block.Header{Nonce: 2, Round: 2}, nil
				}
				return nil, errors.New("err")
			},
			LenCalled:    func() int { return 0 },
			NoncesCalled: func(uint32) []uint64 { return []uint64{1, 2} },
			MaxSizeCalled: func() int {
				return 1000
			},
		}
	}
	coordinator := &testscommon.TransactionCoordinatorMock{
		CreateMbsAndProcessCrossShardTransactionsDstMeCalled: func(data.HeaderHandler, map[string]*processedMb.ProcessedMiniBlockInfo,
			func() bool, func() bool, bool, bool, process.GasProcessingPolicy) (block.MiniBlockSlice, uint32, bool, error) {
			return block.MiniBlockSlice{miniBlock}, 0, true, nil
		},
		CreateMbsAndProcessTransactionsFromMeCalled: func(func() bool) block.MiniBlockSlice {
			*events = append(*events, "body")
			return nil
		},
		ProcessBlockTransactionCalled: func(data.HeaderHandler, *block.Body, func() time.Duration) error {
			*events = append(*events, "process")
			return processTxs()
		},
	}
	chain := &testscommon.ChainHandlerStub{
		GetCurrentBlockHeaderCalled: func() data.HeaderHandler {
			return &block.MetaBlock{Nonce: 0, AccumulatedFeesInEpoch: big.NewInt(0), DevFeesInEpoch: big.NewInt(0)}
		},
		GetCurrentBlockHeaderHashCalled: func() []byte { return hash },
		GetGenesisHeaderCalled:          func() data.HeaderHandler { return &block.Header{Nonce: 0} },
	}
	coreComponents, dataComponents, bootstrapComponents, statusComponents := createMockComponentHolders()
	coreComponents.Hash = hasher
	dataComponents.DataPool = dPool
	dataComponents.BlockChain = chain
	bootstrapComponents.VersionedHdrFactory = &testscommon.VersionedHeaderFactoryStub{
		CreateCalled: func(uint32, uint64) data.HeaderHandler { return &block.MetaBlock{} },
	}
	arguments := createMockMetaArguments(coreComponents, dataComponents, bootstrapComponents, statusComponents)
	arguments.TxCoordinator = coordinator
	arguments.BlockChainHook = hook
	processor, err := blproc.NewMetaProcessor(arguments)
	require.NoError(t, err)
	return processor
}

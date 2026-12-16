package processing_test

import (
	"bytes"
	"encoding/hex"
	"math/big"
	"sync"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/factory"
	factoryMock "github.com/multiversx/mx-chain-go/factory/mock"
	processComp "github.com/multiversx/mx-chain-go/factory/processing"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/drwa"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/components"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/processMocks"
)

type a2019Core struct {
	factory.CoreComponentsHolder
	flags common.EnableEpochsHandler
}

func (c *a2019Core) EnableEpochsHandler() common.EnableEpochsHandler { return c.flags }

// The installed full factory selects the DRWA and Supernova configuration.
// The synthetic, unsubmitted readiness original is identifiable in the body
// and native pool; V3's scheduled entry must stop before either the native
// scheduler or the DRWA first consumer sees it. X48's existing shard test
// and SP2-24's metachain registration-creation block pass separately prove
// the ordinary V3 owner path on this code candidate.
func TestQualX71A2019FactoryV3ScheduledBoundaryHasNoNativeEffects(t *testing.T) {
	for _, meta := range []bool{false, true} {
		name := "shard"
		if meta {
			name = "metachain"
		}
		t.Run(name, func(t *testing.T) {
			shards := factoryMock.NewMultiShardsCoordinatorMock(2)
			if meta {
				shards.CurrentShard = core.MetachainShardId
			}
			args := components.GetProcessComponentsFactoryArgs(shards)
			baseFlags := args.CoreData.EnableEpochsHandler()
			flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.SupernovaFlag)
			flags.IsFlagEnabledCalled = func(flag core.EnableEpochFlag) bool {
				return flag == common.SupernovaFlag || baseFlags.IsFlagEnabled(flag)
			}
			flags.IsFlagEnabledInEpochCalled = func(flag core.EnableEpochFlag, epoch uint32) bool {
				if flag == common.SupernovaFlag {
					return epoch >= 12
				}
				return baseFlags.IsFlagEnabledInEpoch(flag, epoch)
			}
			flags.GetActivationEpochCalled = func(flag core.EnableEpochFlag) uint32 {
				if flag == common.SupernovaFlag {
					return 12
				}
				return baseFlags.GetActivationEpoch(flag)
			}
			args.CoreData = &a2019Core{CoreComponentsHolder: args.CoreData, flags: flags}
			if meta {
				shards.ComputeIdCalled = func(address []byte) uint32 {
					protocol, err := args.CoreData.AddressPubKeyConverter().Decode(testingProtocolSustainabilityAddress)
					require.NoError(t, err)
					if bytes.Equal(protocol, address) {
						return 0
					}
					return shards.CurrentShard
				}
				fundGenesisWallets(t, args)
			}
			t.Cleanup(func() { require.NoError(t, args.State.Close()) })
			pcf, err := processComp.NewProcessComponentsFactory(args)
			require.NoError(t, err)
			pc, err := pcf.Create()
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, pc.Close()) })
			processComp.LanetCovDeploy(t, pcf)
			processComp.LanetCovA2019Supernova(t, pcf, 12, 500)

			user, peer := processComp.R24SP221InstalledStores(pcf)
			payer := bytes.Repeat([]byte{0x71}, 32)
			payerAccount, err := user.LoadAccount(payer)
			require.NoError(t, err)
			require.NoError(t, payerAccount.(state.UserAccountHandler).AddToBalance(big.NewInt(1000000000)))
			require.NoError(t, user.SaveAccount(payerAccount))
			_, err = user.Commit()
			require.NoError(t, err)

			token := []byte("SYNTHETIC-V3-A2-019")
			tx := &transaction.Transaction{Nonce: 0, Value: big.NewInt(0), SndAddr: payer,
				RcvAddr: bytes.Clone(core.ESDTSCAddress), GasPrice: 1, GasLimit: 1000000,
				Data:    []byte(drwa.RegistrationReadinessFunctionName + "@" + hex.EncodeToString(token)),
				ChainID: []byte(args.CoreData.ChainID()), Version: 1}
			txHash, err := core.CalculateHash(args.CoreData.InternalMarshalizer(), args.CoreData.Hasher(), tx)
			require.NoError(t, err)
			encodedTx, err := args.CoreData.InternalMarshalizer().Marshal(tx)
			require.NoError(t, err)
			pool := args.Data.Datapool().Transactions()
			receiptPool, ok := pool.(interface {
				NativeValidationReceiptFor([]byte, string, *transaction.Transaction) *nativeValidation.NativeValidationReceipt
			})
			require.True(t, ok)
			route := process.ShardCacherIdentifier(shards.SelfId(), shards.SelfId())
			pool.AddData(txHash, tx, len(encodedTx), route)
			miniBlock := &block.MiniBlock{Type: block.TxBlock, SenderShardID: shards.SelfId(), ReceiverShardID: shards.SelfId(), TxHashes: [][]byte{txHash}}
			miniBlockHash, err := core.CalculateHash(args.CoreData.InternalMarshalizer(), args.CoreData.Hasher(), miniBlock)
			require.NoError(t, err)
			mbHeader := block.MiniBlockHeader{Hash: miniBlockHash, Type: block.TxBlock, SenderShardID: shards.SelfId(), ReceiverShardID: shards.SelfId(), TxCount: 1}
			require.NoError(t, mbHeader.SetProcessingType(int32(block.Scheduled)))
			var header data.HeaderHandler
			if meta {
				header = &block.MetaBlockV3{Epoch: 12, Round: 500, Nonce: 1, TimestampMs: 1000, ChainID: []byte(args.CoreData.ChainID()), MiniBlockHeaders: []block.MiniBlockHeader{mbHeader}}
			} else {
				header = &block.HeaderV3{Epoch: 12, Round: 500, Nonce: 1, TimestampMs: 1000, ChainID: []byte(args.CoreData.ChainID()), ShardID: shards.SelfId(), MiniBlockHeaders: []block.MiniBlockHeader{mbHeader}}
			}
			require.False(t, header.HasScheduledSupport(), "pinned native V3 header has no scheduled entry")
			body := &block.Body{MiniBlocks: block.MiniBlockSlice{miniBlock}}
			rawHeader, err := args.CoreData.InternalMarshalizer().Marshal(header)
			require.NoError(t, err)
			rawBody, err := args.CoreData.InternalMarshalizer().Marshal(body)
			require.NoError(t, err)

			executed, savedReceipts := 0, 0
			scheduler := &testscommon.ScheduledTxsExecutionStub{ExecuteAllCalled: func(func() time.Duration) error {
				executed++
				return nil
			}}
			repository := &testscommon.ReceiptsRepositoryStub{SaveReceiptsCalled: func(_ common.ReceiptsHolder, _ data.HeaderHandler, _ []byte) error {
				savedReceipts++
				return nil
			}}
			processor, _, err := pcf.NewBlockProcessor(&testscommon.RequestHandlerStub{}, &processMocks.ForkDetectorStub{}, &factoryMock.EpochStartTriggerStub{},
				&factoryMock.BoostrapStorerStub{}, &testscommon.ValidatorStatisticsProcessorStub{}, &factoryMock.HeaderValidatorStub{}, &factoryMock.BlockTrackerStub{},
				&factoryMock.PendingMiniBlocksHandlerStub{}, &sync.RWMutex{}, scheduler, &testscommon.ProcessedMiniBlocksTrackerStub{},
				repository, &testscommon.BlockProcessingCutoffStub{}, &testscommon.MissingTrieNodesNotifierStub{},
				&testscommon.SentSignatureTrackerStub{}, &processMocks.ExecutionManagerMock{})
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, processor.Close()) })
			processComp.LanetCovA2019Owner(t, pcf)
			type image struct {
				userRoot, peerRoot       []byte
				userJournal, peerJournal int
				registry, phase, credit  []byte
				payerNonce               uint64
				payerBalance             string
				receipts, outputs        int
				validationReceipt        bool
			}
			read := func() image {
				t.Helper()
				var got image
				got.userRoot, err = user.RootHash()
				require.NoError(t, err)
				got.peerRoot, err = peer.RootHash()
				require.NoError(t, err)
				got.userJournal, got.peerJournal = user.JournalLen(), peer.JournalLen()
				system, readErr := user.LoadAccount(core.SystemAccountAddress)
				require.NoError(t, readErr)
				for i, key := range [][]byte{
					[]byte(core.ProtectedKeyPrefix + "DRWA@registry@count"),
					[]byte(core.ProtectedKeyPrefix + "DRWA@convergence@" + string(token)),
					[]byte(core.ProtectedKeyPrefix + "DRWA@carrier@" + string(token)),
				} {
					value, _, readErr := system.(state.UserAccountHandler).RetrieveValue(key)
					require.NoError(t, readErr)
					switch i {
					case 0:
						got.registry = bytes.Clone(value)
					case 1:
						got.phase = bytes.Clone(value)
					case 2:
						got.credit = bytes.Clone(value)
					}
				}
				account, readErr := user.GetExistingAccount(payer)
				require.NoError(t, readErr)
				got.payerNonce = account.GetNonce()
				got.payerBalance = account.(state.UserAccountHandler).GetBalance().String()
				got.receipts = savedReceipts
				got.outputs = len(args.Data.Datapool().UnsignedTransactions().Keys())
				got.validationReceipt = receiptPool.NativeValidationReceiptFor(txHash, route, tx) != nil
				return got
			}
			before := read()
			require.NotEmpty(t, before.registry, "the factory's committed DRWA registry record is observed")
			require.NotEqual(t, "0", before.payerBalance, "the candidate payer has funds to detect a debit")
			err = processor.ProcessScheduledBlock(header, body, func() time.Duration { return time.Second })
			require.Zero(t, executed, "unsupported V3 cannot execute the protected original")
			require.NoError(t, err, "the valid V3 candidate returns at the support guard")
			after := read()
			require.Equal(t, before, after, "scheduled V3 has no root, DRWA record, receipt, output or payer effect")
			t.Logf("A2_019_BOUNDARY role=%s header=%x body=%x tx=%x before=%+v after=%+v executed=%d", name, rawHeader, rawBody, txHash, before, after, executed)
			// The factory's chain predates this in-process funded payer. Bind
			// its prior executed root to that committed fixture root, then use
			// the same V3 header/body at the ordinary proposal entry. A short
			// proposal hash is rejected specifically by the installed finality
			// import owner, proving the ordinary path reaches it. This probe
			// admits no transaction and is separate from the scheduled image.
			prior := args.Data.Blockchain().GetLastExecutedBlockHeader()
			if prior == nil {
				if meta {
					prior = &block.MetaBlock{Nonce: 0, ValidatorStatsRootHash: before.peerRoot}
				} else {
					prior = &block.Header{Nonce: 0, ShardID: shards.SelfId()}
				}
			}
			args.Data.Blockchain().SetLastExecutedBlockHeaderAndRootHash(prior, nil, before.userRoot)
			_, err = processor.ProcessBlockProposal(header, []byte("short"), body)
			require.ErrorIs(t, err, drwa.ErrFinalityImport, "ordinary V3 reaches the installed DRWA import owner")
			require.Equal(t, before, read(), "the ordinary control's deliberate owner refusal has no state effect")
		})
	}
}

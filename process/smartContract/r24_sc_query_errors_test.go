package smartContract

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/dblookupext"
	"github.com/multiversx/mx-chain-go/testscommon/marshallerMock"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	storageMock "github.com/multiversx/mx-chain-go/testscommon/storage"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

func TestR24QueryUnavailableBlockContext(t *testing.T) {
	fault := errors.New("synthetic query dependency unavailable")
	args := createMockArgumentsForSCQuery()
	args.AllowExternalQueriesChan = nil
	svc, err := NewSCQueryService(args)
	require.Nil(t, svc)
	require.ErrorIs(t, err, process.ErrNilAllowExternalQueriesChan)

	for _, stage := range []string{"header index", "header storage", "header read", "header decode", "nonce storage"} {
		t.Run(stage, func(t *testing.T) {
			args := createMockArgumentsForSCQuery()
			args.HistoryRepository = &dblookupext.HistoryRepositoryStub{
				IsEnabledCalled: func() bool { return true },
				GetEpochByHashCalled: func(_ []byte) (uint32, error) {
					if stage == "header index" {
						return 0, fault
					}
					return 1, nil
				},
			}
			args.StorageService = &storageMock.ChainStorerStub{
				GetStorerCalled: func(_ dataRetriever.UnitType) (storage.Storer, error) {
					if stage == "header storage" || stage == "nonce storage" {
						return nil, fault
					}
					return &storageMock.StorerStub{GetFromEpochCalled: func(_ []byte, _ uint32) ([]byte, error) {
						if stage == "header read" {
							return nil, fault
						}
						return []byte("ordinary header"), nil
					}}, nil
				},
			}
			args.Marshaller = &marshallerMock.MarshalizerStub{UnmarshalCalled: func(_ interface{}, _ []byte) error { return fault }}
			svc, err := NewSCQueryService(args)
			require.NoError(t, err)
			query := &process.SCQuery{ScAddress: []byte(DummyScAddress), FuncName: "read", BlockHash: []byte("hash")}
			if stage == "nonce storage" {
				query.BlockHash = nil
				query.BlockNonce = core.OptionalUint64{Value: 1, HasValue: true}
			}
			out, info, err := svc.ExecuteQuery(query)
			require.Error(t, err)
			require.Nil(t, out)
			require.Nil(t, info)
		})
	}
}

func TestR24QueryStopsOnContextFailure(t *testing.T) {
	fault := errors.New("synthetic block context unavailable")
	for _, stage := range []string{"api block", "trie", "epoch start", "epoch hook", "current hook", "header hash"} {
		t.Run(stage, func(t *testing.T) {
			args := createMockArgumentsForSCQuery()
			header := &block.Header{Nonce: 2, Epoch: 1, RootHash: []byte("root")}
			args.MainBlockChain = &testscommon.ChainHandlerStub{
				GetCurrentBlockHeaderCalled:   func() data.HeaderHandler { return header },
				GetCurrentBlockRootHashCalled: func() []byte { return header.RootHash },
			}
			args.APIBlockChain = &testscommon.ChainHandlerStub{
				SetCurrentBlockHeaderAndRootHashCalled: func(_ data.HeaderHandler, _ []byte) error {
					if stage == "api block" {
						return fault
					}
					return nil
				},
			}
			args.StorageService = &storageMock.ChainStorerStub{GetStorerCalled: func(_ dataRetriever.UnitType) (storage.Storer, error) {
				if stage == "epoch start" {
					return nil, fault
				}
				return &storageMock.StorerStub{}, nil
			}}
			args.BlockChainHook = &testscommon.BlockChainHookStub{
				GetAccountsAdapterCalled: func() state.AccountsAdapter {
					return &stateMock.AccountsStub{RecreateTrieCalled: func(_ common.RootHashHolder) error {
						if stage == "trie" {
							return fault
						}
						return nil
					}}
				},
				SetEpochStartHeaderCalled: func(_ data.HeaderHandler) error {
					if stage == "epoch hook" {
						return fault
					}
					return nil
				},
				SetCurrentHeaderCalled: func(_ data.HeaderHandler) error {
					if stage == "current hook" {
						return fault
					}
					return nil
				},
			}
			calls := 0
			args.VmContainer = &mock.VMContainerMock{GetCalled: func(_ []byte) (vmcommon.VMExecutionHandler, error) {
				return &mock.VMExecutionHandlerStub{RunSmartContractCallCalled: func(_ *vmcommon.ContractCallInput) (*vmcommon.VMOutput, error) {
					calls++
					return &vmcommon.VMOutput{ReturnCode: vmcommon.Ok}, nil
				}}, nil
			}}
			args.Marshaller = &marshallerMock.MarshalizerStub{MarshalCalled: func(_ interface{}) ([]byte, error) { return nil, fault }}
			svc, err := NewSCQueryService(args)
			require.NoError(t, err)
			out, info, err := svc.ExecuteQuery(&process.SCQuery{ScAddress: []byte(DummyScAddress), FuncName: "read"})
			require.ErrorIs(t, err, fault)
			require.Nil(t, out)
			require.Nil(t, info)
			if stage == "header hash" {
				require.Equal(t, 1, calls)
			} else {
				require.Zero(t, calls)
			}
		})
	}
}

func TestR24QueryStorageReadErrors(t *testing.T) {
	fault := errors.New("synthetic stored record unavailable")
	for _, stage := range []string{"store", "read", "decode"} {
		t.Run(stage, func(t *testing.T) {
			args := createMockArgumentsForSCQuery()
			args.StorageService = &storageMock.ChainStorerStub{GetStorerCalled: func(_ dataRetriever.UnitType) (storage.Storer, error) {
				if stage == "store" {
					return nil, fault
				}
				return &storageMock.StorerStub{
					GetFromEpochCalled: func(_ []byte, _ uint32) ([]byte, error) {
						if stage == "read" {
							return nil, fault
						}
						return []byte("record"), nil
					},
					GetCalled: func(_ []byte) ([]byte, error) {
						if stage == "read" {
							return nil, fault
						}
						return []byte("record"), nil
					},
				}, nil
			}}
			args.Marshaller = &marshallerMock.MarshalizerStub{UnmarshalCalled: func(_ interface{}, _ []byte) error { return fault }}
			svc, err := NewSCQueryService(args)
			require.NoError(t, err)
			root, err := svc.getRootHashByExecutionResult([]byte("hash"))
			require.ErrorIs(t, err, fault)
			require.Nil(t, root)
			hdr, err := svc.getEpochStartBlockHdr(1)
			require.ErrorIs(t, err, fault)
			require.Nil(t, hdr)
			hdr, err = svc.getBlockHeaderInEpochByHash([]byte("hash"), core.OptionalUint32{Value: 1, HasValue: true})
			require.ErrorIs(t, err, fault)
			require.Nil(t, hdr)
		})
	}
}

func TestR24QueryNonceAndV3ReadContext(t *testing.T) {
	fault := errors.New("synthetic missing stored header")
	args := createMockArgumentsForSCQuery()
	// Use ordinary native header serialization, not a reconstructed state root.
	codec := &marshal.GogoProtoMarshalizer{}
	args.Marshaller = codec
	args.HistoryRepository = &dblookupext.HistoryRepositoryStub{IsEnabledCalled: func() bool { return false }}
	first := &block.Header{Nonce: 10, RootHash: []byte("root")}
	following := &block.HeaderV2{Header: &block.Header{Nonce: 11}, ScheduledRootHash: []byte("scheduled")}
	firstBytes, err := codec.Marshal(first)
	require.NoError(t, err)
	followingBytes, err := codec.Marshal(following)
	require.NoError(t, err)
	lookup := 0
	unavailable := false
	args.StorageService = &storageMock.ChainStorerStub{GetStorerCalled: func(unit dataRetriever.UnitType) (storage.Storer, error) {
		switch unit {
		case dataRetriever.BlockHeaderUnit:
			return &storageMock.StorerStub{GetCalled: func(key []byte) ([]byte, error) {
				switch string(key) {
				case "first":
					return firstBytes, nil
				case "next":
					if unavailable {
						return nil, fault
					}
					return followingBytes, nil
				}
				return nil, fault
			}}, nil
		case dataRetriever.GetHdrNonceHashDataUnit(0):
			return &storageMock.StorerStub{GetCalled: func(_ []byte) ([]byte, error) {
				lookup++
				if lookup == 1 {
					return []byte("first"), nil
				}
				return []byte("next"), nil
			}}, nil
		default:
			return nil, fault
		}
	}}
	svc, err := NewSCQueryService(args)
	require.NoError(t, err)
	h, root, hash, err := svc.extractBlockHeaderAndRootHash(&process.SCQuery{BlockNonce: core.OptionalUint64{Value: 10, HasValue: true}})
	require.NoError(t, err)
	require.IsType(t, following, h)
	require.Equal(t, following.GetNonce(), h.GetNonce())
	require.Equal(t, following.ScheduledRootHash, root)
	require.Equal(t, []byte("next"), hash)
	unavailable = true
	_, _, _, err = svc.getHeaderAndRootHashForBlock(first, []byte("first"))
	require.Error(t, err)
	_, _, _, err = svc.getHeaderAndRootHashForBlockV3(&block.HeaderV3{}, []byte("missing"))
	require.Error(t, err)
	v3 := &block.HeaderV3{LastExecutionResult: &block.ExecutionResultInfo{ExecutionResult: &block.BaseExecutionResult{HeaderHash: []byte("missing")}}}
	_, _, _, err = svc.getHeaderAndRootHashForBlockV3(v3, []byte("missing"))
	require.Error(t, err)
	require.NoError(t, svc.setCurrentBlockInfo(v3, []byte("root"), []byte("header")))
}

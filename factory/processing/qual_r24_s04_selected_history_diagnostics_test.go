package processing

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	nativeBlock "github.com/multiversx/mx-chain-go/process/block"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

type r24S04HistoryStorage struct {
	dataRetriever.StorageService
	readFault  func(dataRetriever.UnitType, []byte) error
	epochFault func([]byte, uint32) error
}

func (s *r24S04HistoryStorage) Get(unit dataRetriever.UnitType, key []byte) ([]byte, error) {
	if s.readFault != nil {
		if err := s.readFault(unit, key); err != nil {
			return nil, err
		}
	}
	return s.StorageService.Get(unit, key)
}

func (s *r24S04HistoryStorage) GetStorer(unit dataRetriever.UnitType) (storage.Storer, error) {
	writer, err := s.StorageService.GetStorer(unit)
	if err != nil || unit != dataRetriever.ExecutionResultsUnit || s.epochFault == nil {
		return writer, err
	}
	return &r24S04HistoryStorer{Storer: writer, fault: s.epochFault}, nil
}

type r24S04HistoryStorer struct {
	storage.Storer
	fault func([]byte, uint32) error
}

func (s *r24S04HistoryStorer) GetFromEpoch(key []byte, epoch uint32) ([]byte, error) {
	if err := s.fault(key, epoch); err != nil {
		return nil, err
	}
	return s.Storer.GetFromEpoch(key, epoch)
}

type r24S04HistoryCodec struct {
	marshal.Marshalizer
	encodeFault func(interface{}) bool
	decodeBytes []byte
	fault       error
	hits        *int
}

func (c *r24S04HistoryCodec) Marshal(value interface{}) ([]byte, error) {
	if c.encodeFault != nil && c.encodeFault(value) {
		(*c.hits)++
		return nil, c.fault
	}
	return c.Marshalizer.Marshal(value)
}

func (c *r24S04HistoryCodec) Unmarshal(value interface{}, raw []byte) error {
	if len(raw) != 0 && bytes.Equal(c.decodeBytes, raw) {
		(*c.hits)++
		return c.fault
	}
	return c.Marshalizer.Unmarshal(value, raw)
}

// Every fault replaces only the targeted read on the existing synthetic
// native selected-path writers. Successful reads always hit the real fixture.
func qualR24S04SelectedHistoryDiagnostics(t *testing.T, source *drwaFinalityEvidence, accounts *state.AccountsDB,
	ctx *drwa.HeaderTimeContext, binding drwa.HolderAppliedPlaneBinding, origin []byte) {
	t.Helper()
	t.Run("S04 selected-history diagnostics SYNTHETIC", func(t *testing.T) {
		h := source.history
		nativeStore, codec, validator := source.storage, source.marshaller, h.validator
		parent, _, _ := h.chain.GetLastExecutedBlockHeaderAndInfo()
		require.NotNil(t, parent)
		epoch := parent.GetEpoch()
		headerUnit := dataRetriever.GetHeadersDataUnit(binding.Shard)
		indexUnit := dataRetriever.GetHdrNonceHashDataUnit(binding.Shard)
		nonceKey := h.nonce.ToByteSlice(parent.GetNonce())
		originRaw, err := nativeStore.Get(headerUnit, origin)
		require.NoError(t, err)
		require.NotEmpty(t, originRaw)

		type snapshot struct {
			root, selectedHash, selectedRoot []byte
			journal                          int
		}
		capture := func(t *testing.T) snapshot {
			t.Helper()
			root, err := accounts.RootHash()
			require.NoError(t, err)
			_, hash, selectedRoot := h.chain.GetLastExecutedBlockHeaderAndInfo()
			return snapshot{bytes.Clone(root), bytes.Clone(hash), bytes.Clone(selectedRoot), accounts.JournalLen()}
		}
		accepted := func(t *testing.T) ([]byte, []drwa.NativeD01SelectedState, int) {
			t.Helper()
			before := capture(t)
			root, err := source.ReadNativeD01SelectedHistory(ctx, binding, origin)
			require.NoError(t, err)
			require.Equal(t, before, capture(t))
			states, budget, err := source.ReadNativeD01SelectedStates(ctx, binding)
			require.NoError(t, err)
			require.Equal(t, before, capture(t))
			return root, states, budget
		}
		wantRoot, wantStates, wantBudget := accepted(t)
		require.Len(t, wantRoot, source.hasher.Size())
		require.Len(t, wantStates, 3)
		require.Positive(t, wantBudget)

		restore := func() {
			source.storage, source.marshaller, h.validator = nativeStore, codec, validator
		}
		t.Cleanup(restore)
		fault := errors.Join(storage.ErrPersisterAccess, errors.New("synthetic device not found"))
		native := errors.Join(vm.ErrDRWAExecution, fault)
		missingSet := errors.Join(vm.ErrDRWAValidatorSetUnavailable, errors.New("synthetic native prerequisite"))
		decode := errors.New("synthetic unsupported persisted header")

		type injectFault func(*testing.T, *int)
		selected := func(unit dataRetriever.UnitType, key []byte, cause error) injectFault {
			return func(_ *testing.T, hits *int) {
				source.storage = &r24S04HistoryStorage{StorageService: nativeStore, readFault: func(got dataRetriever.UnitType, read []byte) error {
					if got != unit || !bytes.Equal(read, key) {
						return nil
					}
					(*hits)++
					return cause
				}}
			}
		}
		result := func(key []byte, occurrence int, cause error) injectFault {
			return func(_ *testing.T, hits *int) {
				source.storage = &r24S04HistoryStorage{StorageService: nativeStore, epochFault: func(read []byte, readEpoch uint32) error {
					if readEpoch != epoch || !bytes.Equal(read, key) {
						return nil
					}
					(*hits)++
					if *hits == occurrence {
						return cause
					}
					return nil
				}}
			}
		}
		encoding := func(nonce uint64, linkOnly bool) injectFault {
			return func(t *testing.T, hits *int) {
				encodeFault := func(value interface{}) bool {
					header, ok := value.(data.HeaderHandler)
					return ok && header.GetShardID() == binding.Shard && header.GetNonce() == nonce
				}
				faultCodec := &r24S04HistoryCodec{Marshalizer: codec, encodeFault: encodeFault, fault: fault, hits: hits}
				if !linkOnly {
					source.marshaller = faultCodec
					return
				}
				nativeValidator, err := nativeBlock.NewHeaderValidator(nativeBlock.ArgsHeaderValidator{
					Hasher: source.hasher, Marshalizer: faultCodec, EnableEpochsHandler: enableEpochsHandlerMock.NewEnableEpochsHandlerStub(),
				})
				require.NoError(t, err)
				h.validator = nativeValidator
			}
		}
		decoding := func(cause error) injectFault {
			return func(_ *testing.T, hits *int) {
				source.marshaller = &r24S04HistoryCodec{Marshalizer: codec, decodeBytes: originRaw, fault: cause, hits: hits}
			}
		}
		for _, tc := range []struct {
			name         string
			class, cause error
			wantReads    int
			identity     bool
			inject       injectFault
		}{
			{"stored header", vm.ErrDRWAExecution, fault, 1, false, selected(headerUnit, origin, fault)},
			{"nonce index", vm.ErrDRWAExecution, fault, 1, false, selected(indexUnit, nonceKey, fault)},
			{"selected parent result", vm.ErrDRWAExecution, fault, 1, false, result(binding.Predecessor, 1, fault)},
			{"carried origin result", vm.ErrDRWAExecution, fault, 1, false, result(origin, 1, fault)},
			{"final parent reread", vm.ErrDRWAExecution, fault, 2, false, result(binding.Predecessor, 2, fault)},
			{"already typed execution", vm.ErrDRWAExecution, native, 1, true, selected(headerUnit, origin, native)},
			{"already typed prerequisite", vm.ErrDRWAValidatorSetUnavailable, missingSet, 1, true, selected(headerUnit, origin, missingSet)},
			{"lawful missing header", drwa.ErrFinalityImport, nil, 1, false, selected(headerUnit, origin, storage.ErrKeyNotFound)},
			{"lawful missing result epoch", drwa.ErrFinalityImport, nil, 1, false, result(origin, 1, storage.ErrPersisterNotFoundForEpoch)},
			{"selected parent hash", vm.ErrDRWAExecution, fault, 1, false, encoding(parent.GetNonce(), false)},
			{"selected ancestry link serialization", vm.ErrDRWAExecution, fault, 1, false, encoding(wantStates[1].Nonce, true)},
			{"unsupported decode remains refusal", drwa.ErrFinalityImport, nil, 0, false, decoding(decode)},
			{"typed decode", vm.ErrDRWAValidatorSetUnavailable, missingSet, 0, true, decoding(missingSet)},
		} {
			t.Run(tc.name, func(t *testing.T) {
				check := func(t *testing.T, call func(*testing.T) error) {
					t.Helper()
					defer restore()
					hits := 0
					before := capture(t)
					tc.inject(t, &hits)
					err := call(t)
					require.Equal(t, before, capture(t))
					require.ErrorIs(t, err, tc.class)
					if tc.class == drwa.ErrFinalityImport {
						require.Equal(t, drwa.ErrFinalityImport, err)
					}
					if tc.class != vm.ErrDRWAExecution {
						require.NotErrorIs(t, err, vm.ErrDRWAExecution)
					}
					if tc.class != vm.ErrDRWAValidatorSetUnavailable {
						require.NotErrorIs(t, err, vm.ErrDRWAValidatorSetUnavailable)
					}
					if tc.cause != nil {
						require.ErrorIs(t, err, tc.cause)
					}
					if tc.identity {
						require.True(t, err == tc.cause)
					}
					if tc.wantReads == 0 {
						require.Positive(t, hits)
					} else {
						require.Equal(t, tc.wantReads, hits)
					}
					restore()
					root, states, budget := accepted(t)
					require.Equal(t, wantRoot, root)
					require.Equal(t, wantStates, states)
					require.Equal(t, wantBudget, budget)
				}
				t.Run("origin", func(t *testing.T) {
					check(t, func(t *testing.T) error {
						root, err := source.ReadNativeD01SelectedHistory(ctx, binding, origin)
						require.Nil(t, root)
						return err
					})
				})
				t.Run("states", func(t *testing.T) {
					check(t, func(t *testing.T) error {
						states, budget, err := source.ReadNativeD01SelectedStates(ctx, binding)
						require.Nil(t, states)
						require.Zero(t, budget)
						return err
					})
				})
			})
		}

		t.Run("shared decoder retains the internal refusal cause", func(t *testing.T) {
			defer restore()
			hits := 0
			before := capture(t)
			decoding(decode)(t, &hits)
			budget := h.maxBytes
			head, err := source.readCanonicalStoredHeader(h, origin, &budget, selectedHistoryD01)
			require.Nil(t, head)
			require.ErrorIs(t, err, drwa.ErrFinalityImport)
			require.ErrorIs(t, err, decode)
			require.NotErrorIs(t, err, vm.ErrDRWAExecution)
			require.Positive(t, hits)
			require.Equal(t, h.maxBytes, budget)
			require.Equal(t, before, capture(t))
			restore()
			root, states, allowance := accepted(t)
			require.Equal(t, wantRoot, root)
			require.Equal(t, wantStates, states)
			require.Equal(t, wantBudget, allowance)
		})

		t.Run("shared reader retains legacy and S05 raw contracts", func(t *testing.T) {
			defer restore()
			hits := 0
			selected(headerUnit, origin, native)(t, &hits)
			before := capture(t)
			budget := h.maxBytes
			head, err := source.canonicalStoredHeader(h, origin, &budget, selectedHistoryRefusal)
			require.Nil(t, head)
			require.Equal(t, drwa.ErrFinalityImport, err)
			require.Equal(t, h.maxBytes, budget)
			require.Equal(t, before, capture(t))
			head, err = source.canonicalStoredHeaderPreservingErrors(h, origin, &budget)
			require.Nil(t, head)
			require.True(t, err == native)
			require.Equal(t, h.maxBytes, budget)
			require.Equal(t, before, capture(t))
			require.Equal(t, 2, hits)
			restore()
			head, err = source.canonicalStoredHeaderPreservingErrors(h, origin, &budget)
			require.NoError(t, err)
			require.NotNil(t, head)
			require.Equal(t, wantStates[1].Nonce, head.GetNonce())
			require.Equal(t, h.maxBytes-len(originRaw)-len(origin), budget)
			require.Equal(t, before, capture(t))
		})
	})
}

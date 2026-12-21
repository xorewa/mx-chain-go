package drwa

import (
	"bytes"
	"context"
	"encoding/binary"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	nativeBuiltins "github.com/multiversx/mx-chain-vm-common-go/builtInFunctions"
	"github.com/stretchr/testify/require"
)

// Synthetic test fixture only (Claude regack coverage, 254-R4). It reuses the
// existing component fixtures of registrationAckShardSelection_test.go: a
// local native store, the native admin-effect writer and a unit finality
// coordinate provider. Nothing it produces is an ACK, a live finality proof,
// a sealed role or qualification evidence.
type claudeRegackWorld struct {
	store       *qualNativeStore
	registry    *ShardRegistry
	destination *AdminEffectFunction
	owner       *FinalityImport
	selection   *RegistrationAckShardSelection
	source      *sp222Source
	observer    *registrationAckSourceObserver
	provider    *testscommon.BlockInfoProviderStub
	info        common.BlockInfo
	mar         marshal.Marshalizer
	token       []byte
	ids         [][]byte
	legs        []vmcommon.OutputTransfer

	header            *block.HeaderV3
	raw, hash, root   []byte
	next              *block.HeaderV3
	nextRaw, nextHash []byte
	laterRoot         []byte
	settled           *block.ExecutionResult
	ref               RegistrationAckReferenceSnapshot
	records           []RegistrationAckRecordSnapshot
}

func claudeRegackLegs(t *testing.T) ([]byte, [][]byte, []vmcommon.OutputTransfer) {
	t.Helper()
	store := qualRegistrationStore(t, 0)
	t.Cleanup(func() { _ = store.Close() })
	token := []byte(sp232Token)
	mar, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	budget := binary.BigEndian.AppendUint64(nil, 1)
	budget = binary.BigEndian.AppendUint64(budget, uint64(len(sp223BudgetKey)+32))
	budget = binary.BigEndian.AppendUint64(budget, 10)
	budget = binary.BigEndian.AppendUint64(budget, 0)
	qualRecordPut(t, store, []byte(sp223BudgetKey), budget)
	header := &block.MetaBlockV3{Nonce: 11, Round: 15, Epoch: 10, ChainID: []byte("unit-chain"), LastExecutionResult: &block.MetaExecutionResultInfo{}}
	rawHeader, err := mar.Marshal(header)
	require.NoError(t, err)
	metadataHash := hasher.Compute(string(rawHeader))
	execution := &sp223Block{epoch: 10, hash: metadataHash, header: rawHeader}
	limits := sp223Ample()
	funding, err := NewCarrierFunding(ArgsCarrierFunding{Accounts: store, Marshaller: mar, Hasher: hasher, Block: execution,
		Prices: &sp232Prices{price: sp232Price()}, Limits: limits, RecordBytes: 4096})
	require.NoError(t, err)
	domainBytes := bytes.Clone(sp232Domain)
	domain := func() []byte { return bytes.Clone(domainBytes) }
	effects, err := NewAdminEffects(ArgsAdminEffects{Accounts: store, Marshaller: mar, Hasher: hasher, Domain: domain,
		Funding: funding, Block: execution, Evidence: &registrationAckNoEvidence{}, Limits: limits, RecordBytes: 4096, Shards: 3})
	require.NoError(t, err)
	readiness, err := NewBurnForAllReadiness(ArgsBurnForAllReadiness{Accounts: store, Marshaller: mar, Hasher: hasher, Domain: domain,
		Effects: effects, Funding: funding, Roles: &sp233Roles{granted: map[string]bool{}}, Block: execution,
		Flags:  enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.DynamicESDTFlag),
		Limits: limits, RecordBytes: 4096, Shards: 3})
	require.NoError(t, err)
	nativeCap := uint64(8)
	qualRecordPut(t, store, []byte(maxEverTokensKey), binary.BigEndian.AppendUint64(nil, nativeCap))
	_, err = store.Commit()
	require.NoError(t, err)
	registry, boundary := qualRegistrationOwner(t, store, nativeCap)
	require.NoError(t, registry.RegisterToken(qualRegistrationCreator(t, string(token))))
	require.NoError(t, registry.RegisterToken(qualRegistrationCreator(t, "OTHER-abcd12")))
	_, _, err = boundary.Commit()
	require.NoError(t, err)
	accumulator, err := NewOpenEffects(ArgsOpenEffects{Accounts: store, Marshaller: mar, Hasher: hasher, RecordBytes: 4096})
	require.NoError(t, err)
	require.NoError(t, effects.SetOpenEffects(accumulator))
	require.NoError(t, accumulator.Initialize(token))
	output := &vmcommon.VMOutput{}
	_, err = readiness.Open(output, BurnForAllReadinessRequest{TokenID: token, Family: []byte(core.FungibleESDT),
		Origin: metadataHash, Binding: registrationGenesisBinding, Epoch: registrationGenesisEpoch}, 1<<20)
	require.NoError(t, err)
	ids, err := readiness.Effects(token)
	require.NoError(t, err)
	require.Len(t, ids, 2)
	legs := sp232Transfers(output)
	require.Len(t, legs, 6)
	return token, ids, legs
}

// newClaudeRegackWorld builds the shard-0 owner with one first application
// (ids[0]) committed at header, then a second fresh application (ids[1])
// held, committed at next and settled from the fixture's finalized tuple.
func newClaudeRegackWorld(t *testing.T) *claudeRegackWorld {
	t.Helper()
	return buildClaudeRegackWorld(t, false, bindClaudeRegackSyntheticRetention)
}

// newClaudeRegackPendingWorld stops inside the second execution: the fresh
// application of ids[1] is observed but not yet prepared or committed.
func newClaudeRegackPendingWorld(t *testing.T) *claudeRegackWorld {
	t.Helper()
	return buildClaudeRegackWorld(t, true, bindClaudeRegackSyntheticRetention)
}

func bindClaudeRegackSyntheticRetention(s *RegistrationAckShardSelection) error {
	return s.bindNativeApplicationRetention(func() error { return nil })
}

func buildClaudeRegackWorld(t *testing.T, pending bool, bind func(*RegistrationAckShardSelection) error) *claudeRegackWorld {
	t.Helper()
	w := &claudeRegackWorld{}
	w.token, w.ids, w.legs = claudeRegackLegs(t)
	const shard uint32 = 0
	store := qualRegistrationStore(t, 0)
	t.Cleanup(func() { _ = store.Close() })
	w.store = store
	mar, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	w.mar = mar
	coordinator, err := sharding.NewMultiShardCoordinator(3, shard)
	require.NoError(t, err)
	creator, err := nativeBuiltins.NewBuiltInFunctionsCreator(routeBuiltinArgs(store, coordinator, sp232Holder(shard, 7)))
	require.NoError(t, err)
	require.NoError(t, creator.CreateBuiltInFunctionContainer())
	builtIns := creator.BuiltInFunctionContainer()
	registry, err := NewShardRegistry(store, shard)
	require.NoError(t, err)
	w.registry = registry
	require.NoError(t, registry.BeginExecution())
	_, err = registry.DeltaFunction().ProcessBuiltinFunction(nil, nil, &vmcommon.ContractCallInput{
		VMInput: vmcommon.VMInput{CallerAddr: core.ESDTSCAddress, CallValue: big.NewInt(0), CallType: vmData.AsynchronousCall,
			Arguments: [][]byte{w.token, make([]byte, 8), make([]byte, 8)}},
		RecipientAddr: registryDeltaSystemAddress(shard), Function: RegistryDeltaFunctionName})
	require.NoError(t, err)
	_, err = store.Commit()
	require.NoError(t, err)
	require.NoError(t, registry.Committed())
	destination, err := NewAdminEffectFunction(ArgsAdminEffectFunction{Accounts: store, Marshaller: mar, Hasher: hasher, Classifier: registry,
		BuiltIns: builtIns, Shard: shard, ShardOf: coordinator.ComputeId, Domain: func() []byte { return bytes.Clone(sp232Domain) }, RecordBytes: 4096})
	require.NoError(t, err)
	w.destination = destination
	binding, err := NewRegistrationBindingSource(store, mar, hasher, 4096)
	require.NoError(t, err)
	require.NoError(t, destination.SetGenesisBindingSource(binding))
	require.NoError(t, registry.BeginExecution())
	_, err = destination.ProcessBuiltinFunction(nil, nil, sp232Input(t, registryDeltaSystemAddress(shard), w.legs[0], "synthetic local native fixture result"))
	require.NoError(t, err)
	w.root, err = store.Commit()
	require.NoError(t, err)
	require.NoError(t, registry.Committed())

	w.header = &block.HeaderV3{Nonce: 11, Round: 21, Epoch: 3, ShardID: shard, ChainID: []byte("unit-chain")}
	w.raw, err = mar.Marshal(w.header)
	require.NoError(t, err)
	w.hash = hasher.Compute(string(w.raw))
	w.info = holders.NewBlockInfo(w.hash, w.header.Nonce, w.root)
	w.provider = &testscommon.BlockInfoProviderStub{}
	w.provider.GetBlockInfoCalled = func() common.BlockInfo { return w.info }
	wrapper, err := state.NewAccountsDBApi(store, w.provider)
	require.NoError(t, err)
	repo, err := state.NewAccountsRepository(state.ArgsAccountsRepository{FinalStateAccountsWrapper: wrapper, CurrentStateAccountsWrapper: wrapper, HistoricalStateAccountsWrapper: wrapper})
	require.NoError(t, err)
	result := &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{HeaderHash: w.hash, HeaderNonce: w.header.Nonce,
		HeaderRound: w.header.Round, HeaderEpoch: w.header.Epoch, RootHash: w.root}}
	resultRaw, err := mar.Marshal(result)
	require.NoError(t, err)
	w.source = &sp222Source{headers: map[string]data.HeaderHandler{string(w.hash): w.header}, results: map[string][]byte{string(w.hash): resultRaw}, resultEpoch: map[string]uint32{string(w.hash): w.header.Epoch}}
	w.observer = &registrationAckSourceObserver{}
	applicationSource := &registrationAckApplicationTestSource{sp222Source: w.source, registrationAckSourceObserver: w.observer}
	exclusions, err := common.NewRoundExclusionHandler(nil)
	require.NoError(t, err)
	header := w.header
	w.owner, err = NewFinalityImport(ArgsFinalityImport{Accounts: store, Marshaller: mar, Hasher: hasher, SelfShardID: shard, Source: applicationSource,
		RecipientEvidenceBytes: 65536, RecipientProofFlags: claudeRegackRecipientFlags(t), RecipientProofTrieDepth: 5,
		Validator: &canonicalTestValidator{marshaller: mar, hash: hasher.Compute}, Proofs: &canonicalTestProofVerifier{}, Integrity: &canonicalTestIntegrity{},
		Exclusions: exclusions, MaxRecordBytes: 4096, Activation: func(epoch uint32, round uint64) error {
			if epoch != header.Epoch || (round != header.Round && round != header.Round+1) {
				return ErrRegistrationAckUnavailable
			}
			return nil
		}})
	require.NoError(t, err)
	w.selection, err = NewRegistrationAckShardSelection(destination, w.owner, repo, w.provider)
	require.NoError(t, err)
	require.NoError(t, bind(w.selection))
	require.NoError(t, w.owner.registrationApplication.commit(header, w.hash))

	// Second, held application of ids[1] at next.
	w.next = &block.HeaderV3{Nonce: header.Nonce + 1, Round: header.Round + 1, Epoch: header.Epoch, ShardID: shard, ChainID: bytes.Clone(header.ChainID),
		PrevHash: bytes.Clone(w.hash), LastExecutionResult: &block.ExecutionResultInfo{}}
	w.nextRaw, err = mar.Marshal(w.next)
	require.NoError(t, err)
	w.nextHash = hasher.Compute(string(w.nextRaw))
	require.NoError(t, registry.BeginExecution())
	require.NoError(t, w.owner.BeginBlock(w.next, w.nextHash))
	_, err = destination.ProcessBuiltinFunction(nil, nil, sp232Input(t, registryDeltaSystemAddress(shard), w.legs[3], "synthetic later local native fixture result"))
	require.NoError(t, err)
	require.Len(t, w.owner.registrationApplication.items, 1)
	if pending {
		return w
	}
	require.NoError(t, w.owner.PrepareRegistrationApplicationCommit(w.nextHash))
	w.laterRoot, err = store.Commit()
	require.NoError(t, err)
	require.NoError(t, registry.Committed())
	require.NoError(t, w.owner.registrationApplication.commit(w.next, w.nextHash))
	w.owner.EndBlock(true)

	w.settled = &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{HeaderHash: w.nextHash, HeaderNonce: w.next.Nonce,
		HeaderRound: w.next.Round, HeaderEpoch: w.next.Epoch, RootHash: w.laterRoot}}
	settledRaw, err := mar.Marshal(w.settled)
	require.NoError(t, err)
	w.source.headers[string(w.nextHash)] = w.next
	w.source.results[string(w.nextHash)] = settledRaw
	w.source.resultEpoch[string(w.nextHash)] = w.next.Epoch
	w.info = holders.NewBlockInfo(w.nextHash, w.next.Nonce, w.laterRoot)
	require.NoError(t, w.owner.registrationApplication.reconcileCurrentApplicationSettlement(context.Background()))
	w.ref, w.records = w.observer.selected.Snapshot()
	require.Equal(t, w.ids[1], w.ref.Effect)
	require.Equal(t, dataRetriever.ExecutionResultsUnit, w.records[len(w.records)-1].Unit)
	return w
}

func (w *claudeRegackWorld) app() *registrationAckShardApplication {
	return w.owner.registrationApplication
}

// retained replaces the observer's held selection with the given synthetic
// reference and records. It is a fixture edit of the unit journal only.
func (w *claudeRegackWorld) retained(ref RegistrationAckReferenceSnapshot, records []RegistrationAckRecordSnapshot) {
	w.observer.selected = &RegistrationAckRetainedSelection{reference: ref, records: records}
	w.observer.refs = []RegistrationAckReferenceSnapshot{ref}
}

func claudeRegackCloneRef(ref RegistrationAckReferenceSnapshot) RegistrationAckReferenceSnapshot {
	ref.Consumer, ref.Token, ref.Effect, ref.Outcome = bytes.Clone(ref.Consumer), bytes.Clone(ref.Token), bytes.Clone(ref.Effect), bytes.Clone(ref.Outcome)
	return ref
}

func claudeRegackCloneRecords(records []RegistrationAckRecordSnapshot) []RegistrationAckRecordSnapshot {
	out := make([]RegistrationAckRecordSnapshot, len(records))
	for i, r := range records {
		r.Hash, r.Record = bytes.Clone(r.Hash), bytes.Clone(r.Record)
		out[i] = r
	}
	return out
}

// claudeRegackRetention is a synthetic unit journal: the existing component
// observer plus labelled synthetic history and dismissal answers.
type claudeRegackRetention struct {
	*registrationAckSourceObserver
	history   func(context.Context, RegistrationAckReferenceSnapshot) (common.BlockInfo, data.BaseExecutionResultHandler, error)
	dismiss   func(*RegistrationAckDismissedApplication) error
	dismissed []*RegistrationAckDismissedApplication
}

func (r *claudeRegackRetention) ReadFinalizedRegistrationResult(ctx context.Context, ref RegistrationAckReferenceSnapshot) (common.BlockInfo, data.BaseExecutionResultHandler, error) {
	if r.history == nil {
		return nil, nil, ErrRegistrationAckUnavailable
	}
	return r.history(ctx, ref)
}

func (r *claudeRegackRetention) DismissRegistrationAckApplication(d *RegistrationAckDismissedApplication) error {
	r.dismissed = append(r.dismissed, d)
	if r.dismiss == nil {
		return nil
	}
	return r.dismiss(d)
}

// claudeRegackPlainRetention is the same observer without any history or
// dismissal capability.
type claudeRegackPlainRetention struct {
	*registrationAckSourceObserver
}

// claudeRegackUnencodable is a synthetic execution-result view that the
// native proto marshaller cannot encode.
type claudeRegackUnencodable struct {
	data.BaseExecutionResultHandler
}

func (u *claudeRegackUnencodable) IsInterfaceNil() bool { return u == nil }

// advance finalizes a later empty shard block above next, so that the held
// application is older than the current finalized tuple. The root does not
// change; no DRWA state is written.
func (w *claudeRegackWorld) advance(t *testing.T) (*block.HeaderV3, []byte) {
	t.Helper()
	later := &block.HeaderV3{Nonce: w.next.Nonce + 1, Round: w.next.Round, Epoch: w.next.Epoch, ShardID: w.next.ShardID,
		ChainID: bytes.Clone(w.next.ChainID), PrevHash: bytes.Clone(w.nextHash), LastExecutionResult: &block.ExecutionResultInfo{}}
	raw, err := w.mar.Marshal(later)
	require.NoError(t, err)
	hash := w.owner.args.Hasher.Compute(string(raw))
	result := &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{HeaderHash: hash, HeaderNonce: later.Nonce,
		HeaderRound: later.Round, HeaderEpoch: later.Epoch, RootHash: w.laterRoot}}
	resultRaw, err := w.mar.Marshal(result)
	require.NoError(t, err)
	w.source.headers[string(hash)] = later
	w.source.results[string(hash)] = resultRaw
	w.source.resultEpoch[string(hash)] = later.Epoch
	w.info = holders.NewBlockInfo(hash, later.Nonce, w.laterRoot)
	return later, hash
}

// claudeRegackRecipientFlags is the reader's native flag view: on the s11
// balanced geometry the data tries are auto-balanced, as from epoch 1 in
// cmd/node/config/enableEpochs.toml, and the reader resolves the hashed key.
func claudeRegackRecipientFlags(t *testing.T) *enableEpochsHandlerMock.EnableEpochsHandlerStub {
	flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub()
	if geometry := s11GeometryFor(t); geometry != nil && geometry.balanced {
		flags.AddActiveFlags(common.AutoBalanceDataTriesFlag)
		// The reader asks per source epoch (recipientSourceEpochFlags).
		flags.IsFlagEnabledInEpochCalled = func(flag core.EnableEpochFlag, _ uint32) bool {
			return flag == common.AutoBalanceDataTriesFlag
		}
	}
	return flags
}

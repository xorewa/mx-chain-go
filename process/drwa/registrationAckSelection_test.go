package drwa

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/api"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	stateMock "github.com/multiversx/mx-chain-go/testscommon/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// The service test never creates or accepts canonical or ACK evidence.
type registrationAckNoEvidence struct{}

type registrationAckUnavailableIntegrity struct{ canonicalTestIntegrity }

func (*registrationAckUnavailableIntegrity) Verify(data.HeaderHandler) error {
	return ErrRegistrationAckUnavailable
}

func (*registrationAckNoEvidence) IsInterfaceNil() bool { return false }
func (*registrationAckNoEvidence) ReadFinalItem(uint32, []byte, []byte) ([]byte, []byte, error) {
	return nil, nil, ErrRegistrationAckUnavailable
}

// This test-only retention dependency never accepts a completion or a witness.
type registrationAckPendingReferenceFixture struct {
	refs         []RegistrationAckReferenceSnapshot
	refsErr      error
	releaseCalls int
	retainCalls  int
	anchor       *RegistrationAckAnchor
	anchorErr    error
	afterAnchor  func()
}

// This observer records native metadata only; it never issues an ACK.
func (f *registrationAckPendingReferenceFixture) RetainRegistrationAckAnchor(anchor *RegistrationAckAnchor) error {
	f.anchor = anchor
	if f.afterAnchor != nil {
		f.afterAnchor()
	}
	return f.anchorErr
}

func (f *registrationAckPendingReferenceFixture) RetainRegistrationAck(*RegistrationAckRetainedSelection) error {
	f.retainCalls++
	return ErrRegistrationAckUnavailable
}
func (f *registrationAckPendingReferenceFixture) RegistrationAckReferences() ([]RegistrationAckReferenceSnapshot, error) {
	return f.refs, f.refsErr
}
func (f *registrationAckPendingReferenceFixture) ReleaseRegistrationAck(*RegistrationAckCompletedReference) error {
	f.releaseCalls++
	return ErrRegistrationAckUnavailable
}

// This wrapper is only for expected protected store read failures; it never
// issues a proof, successful registration, effect, or ACK.
type registrationAckFaultAccount struct {
	state.UserAccountHandler
	key, value []byte
	err        error
	onRead     func()
}

func (a *registrationAckFaultAccount) RetrieveValue(key []byte) ([]byte, uint32, error) {
	if bytes.Equal(key, a.key) {
		if a.onRead != nil {
			a.onRead()
		}
		return bytes.Clone(a.value), 0, a.err
	}
	return a.UserAccountHandler.RetrieveValue(key)
}

// The native writer may be temporarily unavailable for an existing header.
// This test wrapper never substitutes encoded bytes or changes a proof.
type r22HeaderMarshalUnavailable struct {
	marshal.Marshalizer
	header  data.HeaderHandler
	failure error
}

func (m *r22HeaderMarshalUnavailable) Marshal(obj interface{}) ([]byte, error) {
	if header, ok := obj.(data.HeaderHandler); ok && header == m.header {
		return nil, m.failure
	}
	return m.Marshalizer.Marshal(obj)
}

// Fail only a user-account decode on an otherwise native path. The first
// or repeated decoding of the real account can be unavailable; no bytes
// are changed and the original codec handles every successful decode.
type r22AccountDecodeUnavailable struct {
	marshal.Marshalizer
	calls, failAt int
	failure       error
}

// Fail the two independently read native proofs after the retained source
// has been verified. Both decode calls must keep their own failure class.
type y11DualProofDecodeUnavailable struct {
	marshal.Marshalizer
	calls  int
	first  error
	second error
}

func (m *y11DualProofDecodeUnavailable) Unmarshal(obj interface{}, raw []byte) error {
	if _, ok := obj.(*block.HeaderProof); ok {
		m.calls++
		switch m.calls {
		case 1:
			return m.first
		case 2:
			return m.second
		}
	}
	return m.Marshalizer.Unmarshal(obj, raw)
}

func (m *r22AccountDecodeUnavailable) Unmarshal(obj interface{}, raw []byte) error {
	if _, ok := obj.(state.UserAccountHandler); ok {
		m.calls++
		if m.calls == m.failAt {
			return m.failure
		}
	}
	return m.Marshalizer.Unmarshal(obj, raw)
}

// Native header verification/storage outages are scoped to a real fixture
// header; all other checks delegate unchanged to the original verifier.
type r22HeaderIntegrityUnavailable struct {
	process.HeaderIntegrityVerifier
	nonce   uint64
	shard   uint32
	failure error
}

func (v *r22HeaderIntegrityUnavailable) Verify(h data.HeaderHandler) error {
	if h.GetNonce() == v.nonce && h.GetShardID() == v.shard {
		return v.failure
	}
	return v.HeaderIntegrityVerifier.Verify(h)
}

// The retained selection verifies the executed header once while recording
// the native witness and again after proving the selected source path.
type y11SecondExecutedHeaderUnavailable struct {
	process.HeaderIntegrityVerifier
	nonce   uint64
	shard   uint32
	calls   int
	failure error
}

func (v *y11SecondExecutedHeaderUnavailable) Verify(h data.HeaderHandler) error {
	if h.GetNonce() == v.nonce && h.GetShardID() == v.shard {
		v.calls++
		if v.calls == 2 {
			return v.failure
		}
	}
	return v.HeaderIntegrityVerifier.Verify(h)
}

type r22SigningSetUnavailable struct {
	process.InterceptedHeaderSigVerifier
	failure error
}

func (v *r22SigningSetUnavailable) RequireDRWASigningSet(uint32, uint32) error { return v.failure }

type y05MetaSigningSetFault struct {
	process.InterceptedHeaderSigVerifier
	failure error
	calls   int
}

func (v *y05MetaSigningSetFault) RequireDRWASigningSet(epoch, shard uint32) error {
	if shard == core.MetachainShardId {
		v.calls++
		return v.failure
	}
	if delegate, ok := v.InterceptedHeaderSigVerifier.(interface{ RequireDRWASigningSet(uint32, uint32) error }); ok {
		return delegate.RequireDRWASigningSet(epoch, shard)
	}
	return ErrRegistrationAckUnavailable
}

// A protected read can become unavailable after an earlier successful read.
// All successful reads come directly from the original committed account.
type r22SlotReadUnavailable struct {
	state.UserAccountHandler
	key     []byte
	reads   int
	failure error
}

func (a *r22SlotReadUnavailable) RetrieveValue(key []byte) ([]byte, uint32, error) {
	if bytes.Equal(key, a.key) {
		a.reads++
		if a.reads > 1 {
			return nil, 0, a.failure
		}
	}
	return a.UserAccountHandler.RetrieveValue(key)
}

// Expected unavailable dependency only. It observes the native owner's
// selected read keys and never returns a record, proof, or ACK.
type registrationAckUnavailableSourceFixture struct {
	keys   [][]byte
	shards []uint32
	seen   chan struct{}
}

func (*registrationAckUnavailableSourceFixture) authorizeMeta() error { return nil }
func (s *registrationAckUnavailableSourceFixture) readCurrent(ctx context.Context, shard uint32, key []byte, _ int) (nativeRegistrationAppliedSource, error) {
	s.keys = append(s.keys, bytes.Clone(key))
	s.shards = append(s.shards, shard)
	if s.seen != nil {
		select {
		case s.seen <- struct{}{}:
		default:
		}
		<-ctx.Done()
	}
	return nativeRegistrationAppliedSource{}, ErrRegistrationAckUnavailable
}

// Test-scoped adapter with the production current-only source contract.
// It delegates the actual native current observation unchanged; it provides
// no retained association, no evidence and no new authorization.
type r22CurrentOnlyRegistrationSource struct{ registrationSourceOwner }

// Component fixture only: source data comes from the actual native applied
// account, and the route must pass the real native cryptographic verifier.
// There is no production principal, network or live ACK in this test.
type registrationAckActualItemFixture struct {
	key             []byte
	token, effect   []byte
	actual          nativeRegistrationAppliedSource
	first           nativeRegistrationAppliedSource
	firstErr        error
	authorityErr    error
	authorityCalls  int
	authorityFailAt int
}

func (s *registrationAckActualItemFixture) authorizeMeta() error {
	s.authorityCalls++
	if s.authorityFailAt != 0 && s.authorityCalls != s.authorityFailAt {
		return nil
	}
	return s.authorityErr
}
func (s *registrationAckActualItemFixture) readCurrent(_ context.Context, shard uint32, key []byte, _ int) (nativeRegistrationAppliedSource, error) {
	if shard != 0 || !bytes.Equal(key, s.key) {
		return nativeRegistrationAppliedSource{}, ErrRegistrationAckUnavailable
	}
	return s.actual, nil
}

// Test-scoped supplier: the first source is the existing native applied
// account fixture, independently fixed before the current observation moves.
func (s *registrationAckActualItemFixture) readFirstRetained(_ context.Context, shard uint32, token, effect, key []byte, _ int) (RegistrationAckShardTarget, nativeRegistrationAppliedSource, error) {
	if s.firstErr != nil || shard != 0 || !bytes.Equal(token, s.token) || !bytes.Equal(effect, s.effect) || !bytes.Equal(key, s.key) {
		return RegistrationAckShardTarget{}, nativeRegistrationAppliedSource{}, ErrRegistrationAckUnavailable
	}
	return RegistrationAckShardTarget{EffectID: bytes.Clone(s.effect), Shard: shard,
		FinalNonce: s.first.nonce, FinalHash: bytes.Clone(s.first.hash), FinalRoot: bytes.Clone(s.first.root)}, s.first, nil
}

type registrationAckObservedSelection struct {
	registrationAckPendingReferenceFixture
	selected    *RegistrationAckRetainedSelection
	retainErr   error
	afterRetain func()
}

func (s *registrationAckObservedSelection) RetainRegistrationAck(value *RegistrationAckRetainedSelection) error {
	if s.retainErr != nil {
		return s.retainErr
	}
	if value == nil || s.selected != nil {
		return ErrRegistrationAckUnavailable
	}
	s.selected = value
	if s.afterRetain != nil {
		s.afterRetain()
	}
	return nil
}

// This component observer holds the exact opaque current-source selection.
// Durable restart is separately exercised in the real journal factory.
type registrationAckSourceObserver struct {
	registrationAckObservedSelection
	recordsErr                  error
	missingRecord               []byte
	recordReads, failRecordRead int
}

func (s *registrationAckSourceObserver) RetainRegistrationAck(value *RegistrationAckRetainedSelection) error {
	if s.retainErr != nil {
		return s.retainErr
	}
	ref, records := value.Snapshot()
	if len(records) == 0 {
		return ErrRegistrationAckUnavailable
	}
	previous, held := s.selected.Snapshot()
	if len(held) != 0 {
		if !bytes.Equal(previous.Consumer, ref.Consumer) || !bytes.Equal(previous.Outcome, ref.Outcome) {
			return ErrRegistrationAckUnavailable
		}
		for _, record := range records {
			found := false
			for _, old := range held {
				if old.Unit == record.Unit && bytes.Equal(old.Hash, record.Hash) {
					found = true
					break
				}
			}
			if !found {
				held = append(held, record)
			}
		}
		s.selected = &RegistrationAckRetainedSelection{reference: ref, records: held}
	} else {
		s.selected = value
	}
	s.refs = []RegistrationAckReferenceSnapshot{ref}
	return nil
}
func (s *registrationAckSourceObserver) RegistrationAckSourceRecords(ref RegistrationAckReferenceSnapshot) ([]RegistrationAckRecordSnapshot, error) {
	s.recordReads++
	if s.recordsErr != nil && (s.failRecordRead == 0 || s.recordReads == s.failRecordRead) {
		return nil, s.recordsErr
	}
	actual, records := s.selected.Snapshot()
	if len(s.missingRecord) != 0 {
		var available []RegistrationAckRecordSnapshot
		for _, record := range records {
			if !bytes.Equal(record.Hash, s.missingRecord) {
				available = append(available, record)
			}
		}
		records = available
	}
	if !bytes.Equal(actual.Consumer, ref.Consumer) || !bytes.Equal(actual.Outcome, ref.Outcome) {
		return nil, ErrRegistrationAckUnavailable
	}
	return records, nil
}

// This local observer accepts only the opaque completion derived by the
// genuine finalized-history owner. Durable journal behavior is qualified in
// factory/processing; this observer checks the component ownership boundary.
type registrationAckReleaseObserver struct {
	registrationAckObservedSelection
	released   *RegistrationAckCompletedReference
	releaseErr error
}

func (s *registrationAckReleaseObserver) ReleaseRegistrationAck(completed *RegistrationAckCompletedReference) error {
	if completed == nil || len(s.refs) != 1 || s.released != nil {
		return ErrRegistrationAckUnavailable
	}
	consumer, outcome := completed.Snapshot()
	if !bytes.Equal(consumer, s.refs[0].Consumer) || !bytes.Equal(outcome, s.refs[0].Outcome) {
		return ErrRegistrationAckUnavailable
	}
	if s.releaseErr != nil {
		return s.releaseErr
	}
	s.releaseCalls++
	s.released = completed
	s.refs = nil
	return nil
}

// Test-only composition of native metadata with detached local storage.
type registrationAckNativeRetentionOnly struct {
	*sp222Source
	RegistrationAckRetentionSource
}
type registrationAckNativeAnchorSource struct {
	*registrationAckNativeRetentionOnly
	RegistrationAckAnchorRetentionSource
}

type r22RegistrationAckResultSource struct {
	*sp222Source
	read func([]byte, uint32) ([]byte, error)
}

func (s *r22RegistrationAckResultSource) RegistrationAckExecutionResult(hash []byte, epoch uint32) ([]byte, error) {
	return s.read(hash, epoch)
}

func TestRegistrationAckSelectionNativeCommittedOwner(t *testing.T) {
	qualRegistrationAckSelectionNativeOwner(t, nil, nil)
}

// Compose the existing ordinary original-registration fixture with the
// existing final-root selector fixture. The generated token comes only from
// the actual registration writer; metadata is local fixture evidence, not
// network finality or an ACK. Existing native member/driver behavior remains
// covered by its own tests rather than being replayed here.
func TestQualSP238NativeRegistrationAckProducerSelection(t *testing.T) {
	r := sp238RegistrationNew(t, 1000, func(_ *sp238Registration, accounts state.AccountsAdapter) {
		// The original test registration candidate has the existing bound 2.
		sp238Put(t, accounts, []byte(maxEverTokensKey), binary.BigEndian.AppendUint64(nil, 2))
	})
	r.install()
	code, err := r.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	records, err := newRegistrationRecords(r.w.store, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096)
	require.NoError(t, err)
	intent, err := records.intent(r.ctx.intentID)
	require.NoError(t, err)
	require.Equal(t, "CONSUMED", intent.status)
	qualRegistrationAckSelectionNativeOwner(t, r.w.store.qualNativeStore, intent.tokenID)
}

func qualRegistrationAckSelectionNativeOwner(t *testing.T, registeredStore *qualNativeStore, registeredToken []byte) {
	store := registeredStore
	token := bytes.Clone(registeredToken)
	registered := store != nil
	if !registered {
		store = qualRegistrationStore(t, 0)
		t.Cleanup(func() { _ = store.Close() })
		token = []byte(sp232Token)
	}
	mar, hasher := &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b()
	// Existing normal retained-budget fixture, not a new admission policy.
	if !registered {
		budget := binary.BigEndian.AppendUint64(nil, 1)
		budget = binary.BigEndian.AppendUint64(budget, uint64(len(sp223BudgetKey)+32))
		budget = binary.BigEndian.AppendUint64(budget, 10)
		budget = binary.BigEndian.AppendUint64(budget, 0)
		qualRecordPut(t, store, []byte(sp223BudgetKey), budget)
	}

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
	nativeCap := uint64(2)
	if !registered {
		// Metadata-only qualification uses its original native registry bound;
		// it still has no original consumed-intent lineage and cannot pin.
		nativeCap = 8
		qualRecordPut(t, store, []byte(maxEverTokensKey), binary.BigEndian.AppendUint64(nil, nativeCap))
		_, err = store.Commit()
		require.NoError(t, err)
		registry, boundary := qualRegistrationOwner(t, store, nativeCap)
		require.NoError(t, registry.RegisterToken(qualRegistrationCreator(t, string(token))))
		require.NoError(t, registry.RegisterToken(qualRegistrationCreator(t, "OTHER-abcd12")))
		_, _, err = boundary.Commit()
		require.NoError(t, err)
	}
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
	var applied, laterApplied nativeRegistrationAppliedSource
	t.Run("ordinary-native-shard-owner", func(t *testing.T) {
		applied, laterApplied = checkRegistrationAckShardOwner(t, token, ids, sp232Transfers(output))
	})
	if !registered {
		t.Run("local-final-observation-unavailable", func(t *testing.T) {
			checkRegistrationAckShardOwner(t, token, ids, sp232Transfers(output), true)
		})
	}

	root, err := store.Commit()
	require.NoError(t, err)

	// Real native repository and AccountsDB replay the committed fixture root.
	// The final-block coordinate provider is a local test dependency only;
	// no network finality or proof is claimed.
	info := holders.NewBlockInfo(metadataHash, header.Nonce, root)
	provider := &testscommon.BlockInfoProviderStub{GetBlockInfoCalled: func() common.BlockInfo { return info }}
	wrapper, err := state.NewAccountsDBApi(store, provider)
	require.NoError(t, err)
	repo, err := state.NewAccountsRepository(state.ArgsAccountsRepository{FinalStateAccountsWrapper: wrapper,
		CurrentStateAccountsWrapper: wrapper, HistoricalStateAccountsWrapper: wrapper})
	require.NoError(t, err)
	// The exact previously committed native result metadata is read by the
	// native source owner. No header proof or canonical witness is constructed.
	result := &block.MetaExecutionResult{ExecutionResult: &block.BaseMetaExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
		HeaderHash: metadataHash, HeaderNonce: header.Nonce, HeaderRound: header.Round, HeaderEpoch: header.Epoch, RootHash: root,
	}}}
	resultRaw, err := mar.Marshal(result)
	require.NoError(t, err)
	source := &sp222Source{headers: map[string]data.HeaderHandler{string(metadataHash): header},
		results: map[string][]byte{string(metadataHash): resultRaw}, resultEpoch: map[string]uint32{string(metadataHash): header.Epoch}}
	exclusions, err := common.NewRoundExclusionHandler(nil)
	require.NoError(t, err)
	owner, err := NewFinalityImport(ArgsFinalityImport{Accounts: store, Marshaller: mar, Hasher: hasher,
		SelfShardID: core.MetachainShardId, Source: source,
		Validator: &canonicalTestValidator{marshaller: mar, hash: hasher.Compute}, Proofs: &canonicalTestProofVerifier{},
		Integrity: &canonicalTestIntegrity{}, Exclusions: exclusions, MaxRecordBytes: 4096,
		MetaLinkEntries: qualF3MetaLinkEntries(t),
		Activation: func(epoch uint32, round uint64) error {
			if epoch != header.Epoch || round != header.Round {
				return ErrRegistrationAckUnavailable
			}
			return nil
		}})
	require.NoError(t, err)
	service, err := NewRegistrationAckSelection(readiness, owner, repo, provider)
	require.NoError(t, err)
	t.Run("selected_meta_writer_error_never_falls_back_to_ordinary_read", func(t *testing.T) {
		journal := store.JournalLen()
		ordinary, ordinaryErr := source.ExecutionResult(metadataHash, header.Epoch)
		require.NoError(t, ordinaryErr)
		require.Equal(t, resultRaw, ordinary)

		nativeFault := errors.New("selected metachain result writer unavailable")
		calls := 0
		selected := &r22RegistrationAckResultSource{sp222Source: source}
		selected.read = func(hash []byte, epoch uint32) ([]byte, error) {
			require.Equal(t, metadataHash, hash)
			require.Equal(t, header.Epoch, epoch)
			calls++
			return nil, nativeFault
		}
		owner.args.Source = selected
		defer func() { owner.args.Source = source }()
		final, rows, readErr := registrationAckCommittedRecords(owner, provider, hasher.Size())
		require.Same(t, nativeFault, readErr)
		require.Nil(t, final)
		require.Nil(t, rows)
		require.Equal(t, 1, calls)

		selected.read = source.ExecutionResult
		final, rows, readErr = registrationAckCommittedRecords(owner, provider, hasher.Size())
		require.NoError(t, readErr)
		require.Equal(t, info, final)
		require.Len(t, rows, 2)
		require.Equal(t, rawHeader, rows[0].Record)
		require.Equal(t, resultRaw, rows[1].Record)
		rootAfter, rootErr := store.RootHash()
		require.NoError(t, rootErr)
		require.Equal(t, root, rootAfter)
		require.Equal(t, journal, store.JournalLen())
	})
	t.Run("actual-final-native-registry-derives-only-open-legs", func(t *testing.T) {
		pending, e := service.nativeRegistrationLegs(context.Background(), nativeCap)
		require.NoError(t, e)
		require.Len(t, pending, 6)
		for n, item := range pending {
			require.Equal(t, token, item.token)
			require.Equal(t, ids[n/3], item.effect)
			require.Equal(t, uint32(n%3), item.leg)
			require.Equal(t, metadataHash, item.metaHash)
			require.Equal(t, root, item.metaRoot)
		}
		_, e = service.nativeRegistrationLegs(context.Background(), nativeCap+1)
		require.ErrorIs(t, e, ErrRegistrationAckUnavailable)
		_, e = service.nativeRegistrationLegs(context.Background(), 0)
		require.ErrorIs(t, e, ErrRegistrationAckUnavailable)
		_, e = service.nativeRegistrationLegs(nil, nativeCap)
		require.ErrorIs(t, e, ErrRegistrationAckUnavailable)
		cancelled, cancel := context.WithCancel(context.Background())
		cancel()
		_, e = service.nativeRegistrationLegs(cancelled, nativeCap)
		require.ErrorIs(t, e, ErrRegistrationAckUnavailable)
		absentRepo := &stateMock.AccountsRepositoryStub{GetAccountWithBlockInfoCalled: func([]byte, api.AccountQueryOptions) (vmcommon.AccountHandler, common.BlockInfo, error) {
			return nil, nil, ErrRegistrationAckUnavailable
		}}
		absent, e := NewRegistrationAckSelection(readiness, owner, absentRepo, provider)
		require.NoError(t, e)
		_, e = absent.nativeRegistrationLegs(context.Background(), nativeCap)
		require.ErrorIs(t, e, ErrRegistrationAckUnavailable)
		// A failed final-account repository read is this node's availability
		// fault, even when its selected final tuple would otherwise be valid.
		repositoryFault := vm.DRWALocalRecordFault("final registration account", errors.New("synthetic repository outage"))
		absentRepo.GetAccountWithBlockInfoCalled = func([]byte, api.AccountQueryOptions) (vmcommon.AccountHandler, common.BlockInfo, error) {
			return nil, info, repositoryFault
		}
		_, e = absent.nativeRegistrationLegs(context.Background(), nativeCap)
		require.ErrorIs(t, e, repositoryFault)
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(e))
		absentRepo.GetAccountWithBlockInfoCalled = func([]byte, api.AccountQueryOptions) (vmcommon.AccountHandler, common.BlockInfo, error) {
			return nil, info, nil
		}
		_, e = absent.nativeRegistrationLegs(context.Background(), nativeCap)
		require.ErrorIs(t, e, ErrRegistrationAckUnavailable)
		source.failure = ErrRegistrationAckUnavailable
		_, e = service.nativeRegistrationLegs(context.Background(), nativeCap)
		require.ErrorIs(t, e, ErrRegistrationAckUnavailable)
		source.failure = nil
		// A changing final root cannot transfer any native selection.
		n := 0
		originalProvider := provider.GetBlockInfoCalled
		provider.GetBlockInfoCalled = func() common.BlockInfo {
			n++
			if n >= 2 {
				return holders.NewBlockInfo(metadataHash, header.Nonce+1, root)
			}
			return info
		}
		_, e = service.nativeRegistrationLegs(context.Background(), nativeCap)
		require.ErrorIs(t, e, ErrRegistrationAckUnavailable)
		provider.GetBlockInfoCalled = originalProvider
		actualRaw, actualInfo, e := repo.GetAccountWithBlockInfo(core.SystemAccountAddress, api.AccountQueryOptions{OnFinalBlock: true})
		require.NoError(t, e)
		actualAccount := actualRaw.(state.UserAccountHandler)
		storeFault := vm.DRWALocalRecordFault("native registration index", errors.New("selected protected read unavailable"))
		// Each injected fault is an expected refusal of a protected read;
		// all unaffected fields come from that same actual native account.
		for _, fault := range []struct {
			name     string
			key, raw []byte
			err      error
		}{
			{"cap-read-fault", []byte(maxEverTokensKey), nil, storeFault},
			{"ordinal-read-fault", registryEntryKey(0), nil, storeFault},
			{"missing-cap", []byte(maxEverTokensKey), nil, nil},
			{"bad-count", []byte(registryCountKey), nil, nil},
			{"count-over-cap", []byte(registryCountKey), binary.BigEndian.AppendUint64(nil, nativeCap+1), nil},
			{"missing-ordinal", registryEntryKey(0), nil, nil},
			{"duplicate-ordinal", registryEntryKey(1), token, nil},
			{"missing-membership", append([]byte(registryMemberKeyPrefix), token...), nil, nil},
			{"readiness-unavailable", readiness.key(token), nil, ErrRegistrationAckUnavailable},
			{"open-effect-unavailable", append([]byte(openEffectPrefix), ids[0]...), nil, ErrRegistrationAckUnavailable},
		} {
			if registered && fault.name == "duplicate-ordinal" {
				continue
			}
			t.Run(fault.name, func(t *testing.T) {
				bad := &registrationAckFaultAccount{UserAccountHandler: actualAccount, key: fault.key, value: fault.raw, err: fault.err}
				faultRepo := &stateMock.AccountsRepositoryStub{GetAccountWithBlockInfoCalled: func([]byte, api.AccountQueryOptions) (vmcommon.AccountHandler, common.BlockInfo, error) {
					return bad, actualInfo, nil
				}}
				refused, err := NewRegistrationAckSelection(readiness, owner, faultRepo, provider)
				require.NoError(t, err)
				pending, err := refused.nativeRegistrationLegs(context.Background(), nativeCap)
				require.Error(t, err)
				require.Empty(t, pending)
				if errors.Is(fault.err, storeFault) {
					require.ErrorIs(t, err, storeFault)
					require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
				}
			})
		}
		cancelled, stop := context.WithCancel(context.Background())
		interrupt := &registrationAckFaultAccount{UserAccountHandler: actualAccount, key: registryEntryKey(0), value: token, onRead: stop}
		interruptRepo := &stateMock.AccountsRepositoryStub{GetAccountWithBlockInfoCalled: func([]byte, api.AccountQueryOptions) (vmcommon.AccountHandler, common.BlockInfo, error) {
			return interrupt, actualInfo, nil
		}}
		interrupted, e := NewRegistrationAckSelection(readiness, owner, interruptRepo, provider)
		require.NoError(t, e)
		pending, e = interrupted.nativeRegistrationLegs(cancelled, nativeCap)
		require.ErrorIs(t, e, ErrRegistrationAckUnavailable)
		require.Empty(t, pending)
	})
	for _, id := range ids {
		for leg := uint32(0); leg < 3; leg++ {
			view, readErr := service.Select(token, id, leg)
			require.NoError(t, readErr)
			require.Equal(t, id, view.EffectID)
			require.Equal(t, leg, view.Leg)
			require.Equal(t, leg, view.Shard)
			require.Equal(t, root, view.MetaRoot)
			require.Equal(t, metadataHash, view.MetaHash)
			require.Equal(t, header.Nonce, view.MetaNonce)
			owned, sourceErr := service.selectRegisteredOwned(token, id, leg)
			if registered {
				require.NoError(t, sourceErr)
				require.Equal(t, view, owned.target)
			} else {
				// The original isolated readiness specimen has no original
				// registration association: its observation is still valid,
				// but it cannot reach the private witness source.
				require.ErrorIs(t, sourceErr, ErrRegistrationAckUnavailable)
			}
		}
	}
	if registered {
		// The actual finalized owner can advance or become unavailable
		// between selection and its last recheck. No change to registration
		// bytes or any proof is needed to verify that refusal.
		readFinal := provider.GetBlockInfoCalled
		calls := 0
		provider.GetBlockInfoCalled = func() common.BlockInfo {
			calls++
			return info
		}
		_, sourceErr := service.selectRegisteredOwned(token, ids[0], 0)
		require.NoError(t, sourceErr)
		require.Greater(t, calls, 2)
		last := calls
		calls = 0
		provider.GetBlockInfoCalled = func() common.BlockInfo {
			calls++
			if calls == last {
				return nil
			}
			return info
		}
		_, sourceErr = service.selectRegisteredOwned(token, ids[0], 0)
		require.ErrorIs(t, sourceErr, ErrRegistrationAckUnavailable)
		require.Equal(t, last, calls)
		provider.GetBlockInfoCalled = func() common.BlockInfo { return nil }
		_, sourceErr = service.selectRegisteredOwned(token, ids[0], 0)
		require.ErrorIs(t, sourceErr, ErrRegistrationAckUnavailable)
		provider.GetBlockInfoCalled = readFinal
		after, readErr := store.RootHash()
		require.NoError(t, readErr)
		require.Equal(t, root, after)
		require.Zero(t, store.JournalLen())
	}
	t.Run("native-service-refuses-absent-anchor-or-operator-authority", func(t *testing.T) {
		dependency := &registrationAckPendingReferenceFixture{}
		retentionOnly := &registrationAckNativeRetentionOnly{sp222Source: source, RegistrationAckRetentionSource: dependency}
		originalSource := owner.args.Source
		t.Cleanup(func() { owner.args.Source = originalSource })
		host := &ConvergenceHost{args: ArgsConvergenceHost{Block: owner, Reader: owner.reader}, link: &canonicalR1Inputs{window: owner.metaLink}, evidence: readiness.codec}
		database := filepath.Join(t.TempDir(), "observer3", "db", "storage")
		// The existing unbound native header source is not a retention owner.
		_, err := NewRegistrationAckWitnessService(service, host, database)
		require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
		owner.args.Source = retentionOnly
		_, err = NewRegistrationAckWitnessService(service, host, database)
		require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
		owner.args.Source = &registrationAckNativeAnchorSource{registrationAckNativeRetentionOnly: retentionOnly, RegistrationAckAnchorRetentionSource: dependency}
		nativeWitness, err := NewRegistrationAckWitnessService(service, host, database)
		require.NoError(t, err)
		// No sealed operator authority exists in this fixture; the actual source
		// denies before selection, acquisition, or any proof operation.
		_, err = nativeWitness.acquire(context.Background(), token, ids[0], 0)
		require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
		require.NoError(t, nativeWitness.BindNativeRegistrationRetention(nativeCap))
		require.ErrorIs(t, nativeWitness.BindNativeRegistrationRetention(nativeCap), ErrRegistrationAckUnavailable)
		require.ErrorIs(t, nativeWitness.captureNativeRegistrationLeg(context.Background()), ErrRegistrationAckUnavailable)
		require.Nil(t, dependency.anchor)
		nativeWitness.NotifyNativeRegistrationSettlement()
		nativeWitness.NotifyNativeRegistrationSettlement()
		require.Len(t, nativeWitness.producer.wake, 1)
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { defer close(done); nativeWitness.runNativeRegistrationProducer(ctx) }()
		cancel()
		<-done
		require.Nil(t, dependency.anchor)
		source.failure = ErrRegistrationAckUnavailable
		// Retention's native guard refuses before any selected evidence is read.
		require.ErrorIs(t, nativeWitness.retainSelection(nil, selectedRegistrationAck{}, nativeRegistrationAppliedSource{}, canonicalResultWitness{}), ErrRegistrationAckUnavailable)
		source.failure = nil
		nativeWitness.anchorRetention = nil
		require.ErrorIs(t, nativeWitness.retainSelection(nil, selectedRegistrationAck{}, nativeRegistrationAppliedSource{}, canonicalResultWitness{}), ErrRegistrationAckUnavailable)
	})
	t.Run("creation-owner-uses-exact-native-keys-and-refuses-missing-source", func(t *testing.T) {
		dependency := &registrationAckPendingReferenceFixture{}
		unavailable := &registrationAckUnavailableSourceFixture{}
		witness := &RegistrationAckWitnessService{selection: service, host: &ConvergenceHost{}, source: unavailable, retention: dependency, anchorRetention: dependency}
		require.NoError(t, witness.BindNativeRegistrationRetention(nativeCap))
		require.ErrorIs(t, witness.captureNativeRegistrationLeg(context.Background()), ErrRegistrationAckUnavailable)
		if !registered {
			// A metadata-only readiness record may be observed, but the
			// actual original registration lineage must authorize any pin.
			require.Empty(t, unavailable.keys)
			require.Zero(t, dependency.retainCalls)
			return
		}
		require.Len(t, unavailable.keys, 6)
		for n, key := range unavailable.keys {
			selected, err := service.selectOwned(token, ids[n/3], uint32(n%3))
			require.NoError(t, err)
			require.Equal(t, selected.key, key)
			require.Equal(t, selected.target.Shard, unavailable.shards[n])
		}
		require.Zero(t, dependency.retainCalls)
		require.Zero(t, dependency.releaseCalls)
		dependency.refsErr = ErrRegistrationAckUnavailable
		require.ErrorIs(t, witness.captureNativeRegistrationLeg(context.Background()), ErrRegistrationAckUnavailable)
		dependency.refsErr = nil
		var empty *RegistrationAckWitnessService
		empty.NotifyNativeRegistrationSettlement()
		(&RegistrationAckWitnessService{}).NotifyNativeRegistrationSettlement()
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		require.ErrorIs(t, witness.captureNativeRegistrationLeg(ctx), ErrRegistrationAckUnavailable)
		// A real finalized event wakes the lifecycle owner and cancellation
		// of its active read never produces retention or an ACK.
		unavailable.seen = make(chan struct{}, 1)
		worker, stop := context.WithTimeout(context.Background(), 5*time.Second)
		done := make(chan struct{})
		witness.NotifyNativeRegistrationSettlement()
		go func() { defer close(done); witness.runNativeRegistrationProducer(worker) }()
		select {
		case <-unavailable.seen:
		case <-worker.Done():
			<-done
			t.Fatal("native producer did not reach source read")
		}
		witness.NotifyNativeRegistrationSettlement()
		stop()
		<-done
		require.Zero(t, dependency.retainCalls)
	})
	t.Run("native-anchor-is-required-before-first-acquisition", func(t *testing.T) {
		dependency := &registrationAckPendingReferenceFixture{}
		witness := &RegistrationAckWitnessService{selection: service, retention: dependency, anchorRetention: dependency}
		require.NoError(t, witness.ReconcileRegistrationAckRetention())
		ref, records := dependency.anchor.Snapshot()
		require.Equal(t, metadataHash, ref.Hash)
		require.Len(t, records, 2)
		source.failure = ErrRegistrationAckUnavailable
		require.ErrorIs(t, witness.ReconcileRegistrationAckRetention(), ErrRegistrationAckUnavailable)
		source.failure = nil
		calls := 0
		originalProvider := provider.GetBlockInfoCalled
		provider.GetBlockInfoCalled = func() common.BlockInfo {
			calls++
			if calls == 2 {
				return holders.NewBlockInfo(metadataHash, header.Nonce+1, root)
			}
			return info
		}
		require.ErrorIs(t, witness.ReconcileRegistrationAckRetention(), ErrRegistrationAckUnavailable)
		provider.GetBlockInfoCalled = originalProvider
		dependency.anchorErr = ErrRegistrationAckUnavailable
		require.ErrorIs(t, witness.ReconcileRegistrationAckRetention(), ErrRegistrationAckUnavailable)
		dependency.anchorErr = nil
		dependency.afterAnchor = func() { info = holders.NewBlockInfo(metadataHash, header.Nonce+1, root) }
		require.ErrorIs(t, witness.ReconcileRegistrationAckRetention(), ErrRegistrationAckUnavailable)
		info = holders.NewBlockInfo(metadataHash, header.Nonce, root)
		witness.anchorRetention = nil
		require.ErrorIs(t, witness.ReconcileRegistrationAckRetention(), ErrRegistrationAckUnavailable)
		var empty *RegistrationAckAnchor
		zero, none := empty.Snapshot()
		require.Zero(t, zero.Nonce)
		require.Empty(t, none)
	})
	t.Run("first-v3-settlement-of-legacy-final-waits-for-v3-anchor", func(t *testing.T) {
		legacy := &block.MetaBlock{Nonce: 10, Round: 39, Epoch: header.Epoch, ChainID: bytes.Clone(header.ChainID), RootHash: bytes.Clone(root)}
		legacyRaw, e := mar.Marshal(legacy)
		require.NoError(t, e)
		legacyHash := hasher.Compute(string(legacyRaw))
		source.headers[string(legacyHash)] = legacy
		defer delete(source.headers, string(legacyHash))
		info = holders.NewBlockInfo(legacyHash, legacy.Nonce, root)
		defer func() { info = holders.NewBlockInfo(metadataHash, header.Nonce, root) }()
		journal := &registrationAckPendingReferenceFixture{}
		witness := &RegistrationAckWitnessService{selection: service, retention: journal, anchorRetention: journal}
		// A settled V3 carrier initially names the last legacy execution.
		// There is no V3 certificate to pin yet, and no registration to release.
		require.NoError(t, witness.ReconcileRegistrationAckRetention())
		require.Nil(t, journal.anchor)
		info = holders.NewBlockInfo(metadataHash, header.Nonce, root)
		require.NoError(t, witness.ReconcileRegistrationAckRetention())
		require.NotNil(t, journal.anchor)
		journal.refs = []RegistrationAckReferenceSnapshot{{}}
		info = holders.NewBlockInfo(legacyHash, legacy.Nonce, root)
		require.ErrorIs(t, witness.ReconcileRegistrationAckRetention(), ErrRegistrationAckUnavailable)
		journal.refs = nil
		info = holders.NewBlockInfo(legacyHash, legacy.Nonce, bytes.Repeat([]byte{0xaa}, len(root)))
		require.ErrorIs(t, witness.ReconcileRegistrationAckRetention(), ErrRegistrationAckUnavailable)
		info = holders.NewBlockInfo(legacyHash, legacy.Nonce, root)
		for name, changed := range map[string]data.HeaderHandler{
			"wrong-nonce": &block.MetaBlock{Nonce: legacy.Nonce + 1, Round: legacy.Round, Epoch: legacy.Epoch, ChainID: bytes.Clone(legacy.ChainID), RootHash: bytes.Clone(root)},
			"wrong-root":  &block.MetaBlock{Nonce: legacy.Nonce, Round: legacy.Round, Epoch: legacy.Epoch, ChainID: bytes.Clone(legacy.ChainID), RootHash: bytes.Repeat([]byte{0xbb}, len(root))},
			"wrong-hash":  &block.MetaBlock{Nonce: legacy.Nonce, Round: legacy.Round + 1, Epoch: legacy.Epoch, ChainID: bytes.Clone(legacy.ChainID), RootHash: bytes.Clone(root)},
		} {
			t.Run(name, func(t *testing.T) {
				source.headers[string(legacyHash)] = changed
				require.ErrorIs(t, witness.ReconcileRegistrationAckRetention(), ErrRegistrationAckUnavailable)
				require.Zero(t, journal.releaseCalls)
			})
		}
		source.headers[string(legacyHash)] = legacy
		source.failure = ErrRegistrationAckUnavailable
		require.ErrorIs(t, witness.ReconcileRegistrationAckRetention(), ErrRegistrationAckUnavailable)
		source.failure = nil
		source.headers[string(legacyHash)] = nil
		require.ErrorIs(t, witness.ReconcileRegistrationAckRetention(), ErrRegistrationAckUnavailable)
		source.headers[string(legacyHash)] = legacy
		originalIntegrity := owner.reader.integrity
		owner.reader.integrity = &registrationAckUnavailableIntegrity{}
		require.ErrorIs(t, witness.ReconcileRegistrationAckRetention(), ErrRegistrationAckUnavailable)
		owner.reader.integrity = originalIntegrity
		originalProvider := provider.GetBlockInfoCalled
		reads := 0
		provider.GetBlockInfoCalled = func() common.BlockInfo {
			reads++
			if reads == 2 {
				return holders.NewBlockInfo(legacyHash, legacy.Nonce+1, root)
			}
			return info
		}
		require.ErrorIs(t, witness.ReconcileRegistrationAckRetention(), ErrRegistrationAckUnavailable)
		provider.GetBlockInfoCalled = originalProvider
		info = nil
		require.ErrorIs(t, witness.ReconcileRegistrationAckRetention(), ErrRegistrationAckUnavailable)
		require.Zero(t, journal.releaseCalls)
	})
	t.Run("native-open-history-keeps-reference", func(t *testing.T) {
		owned, e := service.selectOwned(token, ids[0], 0)
		require.NoError(t, e)
		carrier, e := effects.carrier()
		require.NoError(t, e)
		envelope, e := carrier.decode(owned.expected)
		require.NoError(t, e)
		// This exact LEG is created by the existing native E10 producer.
		// A pending all-zero history slot is not a completion, even when a
		// local dependency reports that same zero as its expected outcome.
		dependency := &registrationAckPendingReferenceFixture{refs: []RegistrationAckReferenceSnapshot{
			{Consumer: envelope.legID, Token: token, Effect: ids[0], Leg: 0, Shard: 0, Outcome: make([]byte, hasher.Size())},
		}}
		witness := &RegistrationAckWitnessService{selection: service, retention: dependency, anchorRetention: dependency}
		// Duplicate autonomous creation must not overwrite this exact LEG.
		require.ErrorIs(t, witness.retainSelectionWithMode(token, owned, nativeRegistrationAppliedSource{}, canonicalResultWitness{}, true), ErrRegistrationAckUnavailable)
		require.NoError(t, witness.ReconcileRegistrationAckRetention())
		cause := errors.New("test-only retained final account unavailable")
		localFault := vm.DRWALocalRecordFault("test-only retained final account", cause)
		originalRepo := service.repository
		service.repository = &stateMock.AccountsRepositoryStub{GetAccountWithBlockInfoCalled: func([]byte, api.AccountQueryOptions) (vmcommon.AccountHandler, common.BlockInfo, error) {
			return nil, nil, localFault
		}}
		reconcileErr := witness.ReconcileRegistrationAckRetention()
		service.repository = originalRepo
		require.ErrorIs(t, reconcileErr, cause)
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(reconcileErr))
		require.Zero(t, dependency.releaseCalls)
		ref, records := dependency.anchor.Snapshot()
		require.Equal(t, metadataHash, ref.Hash)
		require.Equal(t, root, ref.Root)
		require.Equal(t, header.Nonce, ref.Nonce)
		require.Len(t, records, 2)
		require.Equal(t, rawHeader, records[0].Record)
		require.Equal(t, resultRaw, records[1].Record)
		records[0].Record[0] ^= 1
		ref.Hash[0] ^= 1
		ref, records = dependency.anchor.Snapshot()
		require.Equal(t, metadataHash, ref.Hash)
		require.Equal(t, rawHeader, records[0].Record)
		source.failure = ErrRegistrationAckUnavailable
		require.ErrorIs(t, witness.ReconcileRegistrationAckRetention(), ErrRegistrationAckUnavailable)
		source.failure = nil
		require.Zero(t, dependency.releaseCalls)
		require.ErrorIs(t, (&RegistrationAckWitnessService{selection: service}).ReconcileRegistrationAckRetention(), ErrRegistrationAckUnavailable)
	})
	_, err = service.Select(token, ids[0], 3)
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	// Native source unavailable is not an authorization or a proof.
	source.failure = ErrRegistrationAckUnavailable
	_, err = service.Select(token, ids[0], 0)
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	source.failure = nil
	// An unavailable native header or native verifier must refuse rather
	// than substitute unverified current metadata.
	source.headers[string(metadataHash)] = nil
	_, err = service.Select(token, ids[0], 0)
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	source.headers[string(metadataHash)] = header
	integrity := owner.reader.integrity
	owner.reader.integrity = &registrationAckUnavailableIntegrity{}
	_, err = service.Select(token, ids[0], 0)
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	owner.reader.integrity = integrity
	delete(source.results, string(metadataHash))
	_, err = service.Select(token, ids[0], 0)
	require.Error(t, err)
	source.results[string(metadataHash)] = nil
	_, err = service.Select(token, ids[0], 0)
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	source.results[string(metadataHash)] = resultRaw
	activation := owner.args.Activation
	owner.args.Activation = func(uint32, uint64) error { return ErrRegistrationAckUnavailable }
	_, err = service.Select(token, ids[0], 0)
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	owner.args.Activation = activation
	domainBytes = nil
	_, err = service.Select(token, ids[0], 0)
	require.ErrorIs(t, err, ErrInvalidAdminEffect)
	domainBytes = bytes.Clone(sp232Domain)
	unavailable := &stateMock.AccountsRepositoryStub{GetAccountWithBlockInfoCalled: func([]byte, api.AccountQueryOptions) (vmcommon.AccountHandler, common.BlockInfo, error) {
		return nil, nil, ErrRegistrationAckUnavailable
	}}
	unavailableService, err := NewRegistrationAckSelection(readiness, owner, unavailable, provider)
	require.NoError(t, err)
	_, err = unavailableService.Select(token, ids[0], 0)
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	require.Zero(t, store.JournalLen())
	finalRoot, err := store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, finalRoot)

	// Expected dependency unavailability is a refusal, never a witness.
	_, err = NewRegistrationAckSelection(readiness, owner, nil, provider)
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	_, err = NewRegistrationAckSelection(readiness, owner, repo, nil)
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	_, err = service.Select(nil, ids[0], 0)
	require.Error(t, err)
	_, err = service.Select(token, nil, 0)
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	calls := 0
	provider.GetBlockInfoCalled = func() common.BlockInfo {
		calls++
		if calls > 2 {
			return nil
		}
		return info
	}
	view, err := service.Select(token, ids[0], 0)
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	require.Empty(t, view.EffectID)
	provider.GetBlockInfoCalled = func() common.BlockInfo { return nil }
	_, err = service.Select(token, ids[0], 0)
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)

	if !registered {
		return
	}
	t.Run("source-creation-binds-native-applied-item-and-native-proof-verifier", func(t *testing.T) {
		// The existing valid native R1 relation fixture uses the same S
		// coordinates as the actual committed destination fixture above.
		f := newCanonicalTestFixture(t, 0, core.MetachainShardId)
		require.Equal(t, applied.hash, f.hash(f.w.Account.ExecutedHeader))
		h := &block.HeaderV3{}
		require.NoError(t, h.Unmarshal(f.w.Account.Header))
		h.ExecutionResults[0].BaseExecutionResult.RootHash = applied.root
		f.w.Account.Header = f.encode(t, h)
		f.w.HeaderProof = f.proof(t, h, f.w.Account.Header)
		f.metas[0].ShardInfoProposal[0].HeaderHash = f.hash(f.w.Account.Header)
		legacy := &block.MetaBlock{Nonce: 29, Round: 39, Epoch: 4, ChainID: []byte("unit-chain"), RandSeed: []byte{29}}
		f.metas[0].PrevHash = f.hash(f.encode(t, legacy))
		f.metas[0].PrevRandSeed = legacy.RandSeed
		f.rechain(t)
		qualF4RecipientNativeProofs(t, f) // established actual native test verifier
		b := &block.MetaBlockV3{}
		require.NoError(t, b.Unmarshal(f.w.Consumer))
		bh := f.hash(f.w.Consumer)
		nativeSource := &sp222Source{headers: map[string]data.HeaderHandler{}, proofs: map[string]data.HeaderProofHandler{}, results: map[string][]byte{}, resultEpoch: map[string]uint32{}}
		hold := func(header data.HeaderHandler, rawProof []byte) {
			hash := f.hash(f.encode(t, header))
			nativeSource.headers[string(hash)] = header
			if len(rawProof) != 0 {
				p := &block.HeaderProof{}
				require.NoError(t, p.Unmarshal(rawProof))
				nativeSource.proofs[string(hash)] = p
			}
		}
		s := &block.HeaderV3{}
		require.NoError(t, s.Unmarshal(f.w.Account.ExecutedHeader))
		hold(s, nil)
		hold(h, f.w.HeaderProof)
		hold(b, nil)
		for i, m := range f.metas {
			hold(m, f.w.MetaProofs[i])
		}
		nativeOwner, e := NewFinalityImport(ArgsFinalityImport{Accounts: store, Marshaller: mar, Hasher: hasher, SelfShardID: core.MetachainShardId,
			Source: nativeSource, Validator: f.reader.validator, Proofs: f.reader.proofs, Integrity: f.reader.integrity, Exclusions: f.reader.exclusions,
			MaxRecordBytes: 4096, MetaLinkEntries: qualF3MetaLinkEntries(t), Activation: func(uint32, uint64) error { return nil }})
		require.NoError(t, e)
		// The existing native owner writes exact predecessor slots in its
		// actual journal; no fixture can supply a membership shortcut.
		for _, m := range []*block.MetaBlockV3{f.metas[1], f.metas[2], b} {
			require.NoError(t, nativeOwner.BeginBlock(m, f.hash(f.encode(t, m))))
			nativeOwner.EndBlock(true)
			_, e = store.Commit()
			require.NoError(t, e)
		}
		metaRoot, e := store.RootHash()
		require.NoError(t, e)
		result := &block.MetaExecutionResult{ExecutionResult: &block.BaseMetaExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
			HeaderHash: bh, HeaderNonce: b.Nonce, HeaderRound: b.Round, HeaderEpoch: b.Epoch, RootHash: metaRoot}}}
		nativeSource.results[string(bh)] = f.encode(t, result)
		nativeSource.resultEpoch[string(bh)] = b.Epoch
		info = holders.NewBlockInfo(bh, b.Nonce, metaRoot)
		provider.GetBlockInfoCalled = func() common.BlockInfo { return info }
		nativeSelection, e := NewRegistrationAckSelection(readiness, nativeOwner, repo, provider)
		require.NoError(t, e)
		// A temporarily unavailable final repository observation must not
		// select the otherwise genuine committed account.
		rawAccount, finalInfo, e := repo.GetAccountWithBlockInfo(core.SystemAccountAddress, api.AccountQueryOptions{OnFinalBlock: true})
		require.NoError(t, e)
		missingInfoRepo := &stateMock.AccountsRepositoryStub{GetAccountWithBlockInfoCalled: func([]byte, api.AccountQueryOptions) (vmcommon.AccountHandler, common.BlockInfo, error) {
			return rawAccount, nil, nil
		}}
		unavailableSelection, e := NewRegistrationAckSelection(readiness, nativeOwner, missingInfoRepo, provider)
		require.NoError(t, e)
		missing, e := unavailableSelection.Select(token, ids[0], 0)
		require.ErrorIs(t, e, ErrRegistrationAckUnavailable)
		require.Empty(t, missing.EffectID)
		selected, e := nativeSelection.selectRegisteredOwned(token, ids[0], 0)
		require.NoError(t, e)
		require.Equal(t, selected.expected, applied.value)
		host, e := NewNativeConvergenceHost(ArgsNativeConvergenceHost{Accounts: store, Marshaller: mar, Hasher: hasher,
			EnableEpochsHandler: f.reader.accounts.args.EnableEpochsHandler, MaxTrieLevelInMemory: 5, Validator: f.reader.validator, Proofs: f.reader.proofs,
			Integrity: f.reader.integrity, Exclusions: f.reader.exclusions, Block: nativeOwner, Limits: limits, RecordBytes: 4096, EvidenceBytes: 1 << 20,
			Activation:     func(uint32, uint64) error { return nil }, // selected synthetic source/consumer era
			MetaLinkShards: 3, MetaLinkSizes: &testscommon.FieldsSizeCheckerMock{IsProofSizeValidCalled: func(p data.HeaderProofHandler) bool { return len(p.GetAggregatedSignature()) != 0 }}})
		require.NoError(t, e)
		observed := &registrationAckObservedSelection{}
		localSource := &registrationAckActualItemFixture{key: selected.key, token: bytes.Clone(token), effect: bytes.Clone(ids[0]), actual: applied, first: applied}
		witness := &RegistrationAckWitnessService{selection: nativeSelection, host: host, source: localSource, retention: observed, anchorRetention: observed}
		require.NoError(t, witness.BindNativeRegistrationRetention(nativeCap))
		// A missing locally held H while assembling the native route is a
		// node-local fault. The retained-origin fallback may not replace it.
		missingH := f.hash(f.w.Account.Header)
		delete(nativeSource.headers, string(missingH))
		_, e = witness.captureSelectedRegistrationAck(context.Background(), token, selected, false)
		require.ErrorIs(t, e, storage.ErrKeyNotFound)
		require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(e))
		require.Nil(t, observed.selected)
		nativeSource.headers[string(missingH)] = h
		// Native component refusals: no unavailable source, mismatched item,
		// missing native proof, stale root, or failed journal can publish pins.
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, e = witness.captureSelectedRegistrationAck(ctx, token, selected, true)
		require.ErrorIs(t, e, ErrRegistrationAckUnavailable)
		localSource.actual.value = nil
		_, e = witness.captureSelectedRegistrationAck(context.Background(), token, selected, true)
		require.ErrorIs(t, e, ErrRegistrationAckUnavailable)
		localSource.actual = applied
		localSource.actual.dataProof = nil
		_, e = witness.captureSelectedRegistrationAck(context.Background(), token, selected, true)
		require.ErrorIs(t, e, ErrRegistrationAckUnavailable)
		localSource.actual = applied
		hh := f.hash(f.w.Account.Header)
		delete(nativeSource.headers, string(hh))
		_, e = witness.captureSelectedRegistrationAck(context.Background(), token, selected, true)
		require.Error(t, e)
		nativeSource.headers[string(hh)] = h
		provider.GetBlockInfoCalled = func() common.BlockInfo { return nil }
		_, e = witness.captureSelectedRegistrationAck(context.Background(), token, selected, true)
		require.ErrorIs(t, e, ErrRegistrationAckUnavailable)
		provider.GetBlockInfoCalled = func() common.BlockInfo { return info }
		localSource.authorityErr = ErrRegistrationAckUnavailable
		_, e = witness.captureSelectedRegistrationAck(context.Background(), token, selected, true)
		require.ErrorIs(t, e, ErrRegistrationAckUnavailable)
		localSource.authorityErr = nil
		observed.retainErr = ErrRegistrationAckUnavailable
		_, e = witness.captureSelectedRegistrationAck(context.Background(), token, selected, true)
		require.ErrorIs(t, e, ErrRegistrationAckUnavailable)
		observed.retainErr = nil
		require.Nil(t, observed.selected)
		// If finality advances following local storage, no witness is returned;
		// the exact recorded reference remains held, never rolled back by age.
		observed.afterRetain = func() { provider.GetBlockInfoCalled = func() common.BlockInfo { return nil } }
		_, e = witness.captureSelectedRegistrationAck(context.Background(), token, selected, true)
		require.ErrorIs(t, e, ErrRegistrationAckUnavailable)
		require.NotNil(t, observed.selected)
		provider.GetBlockInfoCalled = func() common.BlockInfo { return info }
		observed = &registrationAckObservedSelection{}
		witness.retention, witness.anchorRetention = observed, observed
		// An unavailable first-settled owner cannot be replaced by the
		// current native account observation, even though it is valid.
		_, e = (*RegistrationAckWitnessService)(nil).firstRegistrationSource(context.Background(), token, selected)
		require.ErrorIs(t, e, ErrRegistrationAckUnavailable)
		witness.source = &registrationAckUnavailableSourceFixture{}
		_, e = witness.firstRegistrationSource(context.Background(), token, selected)
		require.ErrorIs(t, e, ErrRegistrationAckUnavailable)
		witness.source = localSource
		localSource.first.dataProof = nil
		_, e = witness.captureSelectedRegistrationAck(context.Background(), token, selected, true)
		require.ErrorIs(t, e, ErrRegistrationAckUnavailable)
		require.Nil(t, observed.selected)
		localSource.first = applied
		localSource.firstErr = ErrRegistrationAckUnavailable
		_, e = witness.captureSelectedRegistrationAck(context.Background(), token, selected, true)
		require.ErrorIs(t, e, ErrRegistrationAckUnavailable)
		require.Nil(t, observed.selected)
		localSource.firstErr = nil
		// Exactly one applied fixture item exists; the other five reads refuse.
		require.ErrorIs(t, witness.captureNativeRegistrationLeg(context.Background()), ErrRegistrationAckUnavailable)
		require.NotNil(t, observed.selected)
		ref, pins := observed.selected.Snapshot()
		require.Equal(t, token, ref.Token)
		require.Equal(t, ids[0], ref.Effect)
		require.Equal(t, uint32(0), ref.Leg)
		require.Len(t, pins, 10+len(applied.accountProof)+len(applied.dataProof))
		for _, record := range pins[10:] {
			require.Equal(t, dataRetriever.UserAccountsUnit, record.Unit)
			require.Equal(t, hasher.Compute(string(record.Record)), record.Hash)
		}
		require.Equal(t, dataRetriever.BlockHeaderUnit, pins[1].Unit)
		require.Equal(t, applied.hash, pins[1].Hash)
		require.Equal(t, dataRetriever.ProofsUnit, pins[3].Unit)
		// On cold reconstruction an already held exact LEG remains pending;
		// the original finalized consumer history is the only release owner.
		initialSelection := observed.selected
		observed.refs = []RegistrationAckReferenceSnapshot{ref}
		require.ErrorIs(t, witness.captureNativeRegistrationLeg(context.Background()), ErrRegistrationAckUnavailable)
		require.Same(t, initialSelection, observed.selected)
		require.Zero(t, observed.releaseCalls)

		// Exercise the retention owner's defensive boundary after the actual
		// native verifier returned this fixture's exact valid route. Missing
		// dependencies cannot create a new retained selection. No case
		// constructs a new proof or attempts a production acknowledgement.
		verifiedStore := &registrationAckObservedSelection{}
		witness.retention, witness.anchorRetention = verifiedStore, verifiedStore
		verified, e := witness.captureSelectedRegistrationAck(context.Background(), token, selected, false)
		require.NoError(t, e)
		require.NotNil(t, verifiedStore.selected)
		t.Run("late currentness authorization keeps local read fault", func(t *testing.T) {
			t.Cleanup(func() { localSource.authorityErr, localSource.authorityFailAt = nil, 0 })
			_, ioCause := os.ReadFile(filepath.Join(t.TempDir(), "removed-role.json"))
			require.Error(t, ioCause)
			fault := registrationLocalReadFault("late meta role", ioCause)
			localSource.authorityErr, localSource.authorityCalls, localSource.authorityFailAt = fault, 0, 1
			err := witness.requireRegistrationSourceCurrent(context.Background(), token, selected)
			require.ErrorIs(t, err, ioCause)
			require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
		})
		t.Run("post-retention authorization keeps local read fault", func(t *testing.T) {
			priorRetention, priorAnchor := witness.retention, witness.anchorRetention
			t.Cleanup(func() {
				localSource.authorityErr, localSource.authorityFailAt = nil, 0
				witness.retention, witness.anchorRetention = priorRetention, priorAnchor
			})
			_, ioCause := os.ReadFile(filepath.Join(t.TempDir(), "removed-role-after-retention.json"))
			require.Error(t, ioCause)
			fault := registrationLocalReadFault("late meta role", ioCause)
			probeStore := &registrationAckObservedSelection{}
			witness.retention, witness.anchorRetention = probeStore, probeStore
			localSource.authorityErr, localSource.authorityCalls, localSource.authorityFailAt = fault, 0, 2
			_, err := witness.captureSelectedRegistrationAck(context.Background(), token, selected, false)
			require.ErrorIs(t, err, ioCause)
			require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
			require.NotNil(t, probeStore.selected, "fault must occur after retention")
		})
		t.Run("retained read fault stops candidate scan", func(t *testing.T) {
			_, held := verifiedStore.selected.Snapshot()
			var damaged []RegistrationAckRecordSnapshot
			for i, record := range held {
				if record.Unit != dataRetriever.UserAccountsUnit || bytes.Equal(record.Hash, applied.root) {
					continue
				}
				candidate := append([]RegistrationAckRecordSnapshot(nil), held[:i]...)
				candidate = append(candidate, held[i+1:]...)
				_, fault := witness.readRetainedRegistrationSource(selected, candidate, applied, applied.root)
				if vm.ClassOfDRWAError(fault) == vm.DRWANodeLocal {
					damaged = candidate
					break
				}
			}
			require.NotEmpty(t, damaged, "a missing actual held trie node must fault")
			calls := 0
			_, err := witness.acquireNativeWitnessWithSource(selected, applied, func(root []byte) (nativeRegistrationAppliedSource, error) {
				calls++
				return witness.readRetainedRegistrationSource(selected, damaged, applied, root)
			})
			require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
			require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
			require.Equal(t, 1, calls)
		})
		t.Run("second-executed-header-read-keeps-local-cause", func(t *testing.T) {
			priorRetention, priorAnchor := witness.retention, witness.anchorRetention
			probeStore := &registrationAckObservedSelection{}
			witness.retention, witness.anchorRetention = probeStore, probeStore
			defer func() { witness.retention, witness.anchorRetention = priorRetention, priorAnchor }()
			priorIntegrity := host.args.Reader.integrity
			cause := vm.DRWALocalRecordFault("second executed header read", errors.New("test-only executed header unavailable"))
			probe := &y11SecondExecutedHeaderUnavailable{HeaderIntegrityVerifier: priorIntegrity,
				nonce: s.GetNonce(), shard: s.GetShardID(), failure: cause}
			host.args.Reader.integrity = probe
			defer func() { host.args.Reader.integrity = priorIntegrity }()
			readErr := witness.retainSelectionWithMode(token, selected, applied, verified, false)
			require.Equal(t, 2, probe.calls)
			require.ErrorIs(t, readErr, cause)
			require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(readErr))
			require.Nil(t, probeStore.selected)
		})
		// The original private acquisition owns the same native verified
		// encoding. This is an in-memory component read of the genuine
		// fixture, not a production principal, wire request or live ACK.
		privateStore := &registrationAckObservedSelection{}
		witness.retention, witness.anchorRetention = privateStore, privateStore
		resultBytes, e := witness.acquire(context.Background(), token, ids[0], 0)
		require.NoError(t, e)
		require.NotEmpty(t, resultBytes)
		require.NotNil(t, privateStore.selected)
		privateRef, _ := privateStore.selected.Snapshot()
		require.Equal(t, ref, privateRef)
		t.Run("current-native-proof-without-admitted-first-source-is-pending", func(t *testing.T) {
			// The actual native current item/proof is available in the
			// component; only the existing current-source contract is
			// supplied. The missing receiving association must not credit
			// it as first settlement or retain an invented origin.
			rootBefore, err := store.RootHash()
			require.NoError(t, err)
			journalBefore := store.JournalLen()
			fundingBefore, err := effects.args.Funding.Read(AdminEffectCarrierClass, ids[0])
			require.NoError(t, err)
			openBefore, err := effects.Read(ids[0])
			require.NoError(t, err)
			require.NotNil(t, openBefore)
			missing := &registrationAckObservedSelection{}
			currentOnly := &r22CurrentOnlyRegistrationSource{registrationSourceOwner: localSource}
			service := &RegistrationAckWitnessService{selection: nativeSelection, host: host, source: currentOnly, retention: missing, anchorRetention: missing}
			result, err := service.acquire(context.Background(), token, ids[0], 0)
			require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
			require.Empty(t, result)
			require.Nil(t, missing.selected)
			require.Zero(t, missing.releaseCalls)
			rootAfter, err := store.RootHash()
			require.NoError(t, err)
			require.Equal(t, rootBefore, rootAfter)
			require.Equal(t, journalBefore, store.JournalLen())
			fundingAfter, err := effects.args.Funding.Read(AdminEffectCarrierClass, ids[0])
			require.NoError(t, err)
			require.Equal(t, fundingBefore, fundingAfter)
			openAfter, err := effects.Read(ids[0])
			require.NoError(t, err)
			require.Equal(t, openBefore, openAfter)
		})
		t.Run("bounded-native-window-exact-origin-retry", func(t *testing.T) {
			// Separate, explicitly test-scoped three-slot boundary. The
			// actual native writer builds all three entries from the existing
			// valid headers in a local snapshot; no programme capacity is changed.
			origInfo := info
			origResult := bytes.Clone(nativeSource.results[string(bh)])
			defer func() {
				require.NoError(t, store.RecreateTrie(holders.NewDefaultRootHashesHolder(metaRoot)))
				nativeSource.results[string(bh)] = origResult
				info = origInfo
			}()
			args := nativeOwner.args
			args.MetaLinkEntries = 3
			narrow, e := NewFinalityImport(args)
			require.NoError(t, e)
			for _, header := range []*block.MetaBlockV3{f.metas[1], f.metas[2], b} {
				require.NoError(t, narrow.BeginBlock(header, f.hash(f.encode(t, header))))
				narrow.EndBlock(true)
				_, e = store.Commit()
				require.NoError(t, e)
			}
			root, e := store.RootHash()
			require.NoError(t, e)
			selectedResult := &block.MetaExecutionResult{ExecutionResult: &block.BaseMetaExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{HeaderHash: bh, HeaderNonce: b.Nonce, HeaderRound: b.Round, HeaderEpoch: b.Epoch, RootHash: root}}}
			nativeSource.results[string(bh)] = f.encode(t, selectedResult)
			info = holders.NewBlockInfo(bh, b.Nonce, root)
			selection, e := NewRegistrationAckSelection(readiness, narrow, repo, provider)
			require.NoError(t, e)
			narrowHost, e := NewNativeConvergenceHost(ArgsNativeConvergenceHost{Accounts: store, Marshaller: mar, Hasher: hasher,
				EnableEpochsHandler: f.reader.accounts.args.EnableEpochsHandler, MaxTrieLevelInMemory: 5, Validator: f.reader.validator, Proofs: f.reader.proofs,
				Integrity: f.reader.integrity, Exclusions: f.reader.exclusions, Block: narrow, Limits: limits, RecordBytes: 4096, EvidenceBytes: 1 << 20,
				Activation:     func(uint32, uint64) error { return nil }, // same selected synthetic era on the bounded retry
				MetaLinkShards: 3, MetaLinkSizes: &testscommon.FieldsSizeCheckerMock{IsProofSizeValidCalled: func(p data.HeaderProofHandler) bool { return len(p.GetAggregatedSignature()) != 0 }}})
			require.NoError(t, e)
			held := &registrationAckSourceObserver{}
			supplied := &registrationAckActualItemFixture{key: selected.key, token: bytes.Clone(token), effect: bytes.Clone(ids[0]), actual: applied, first: applied}
			service := &RegistrationAckWitnessService{selection: selection, host: narrowHost, source: supplied, retention: held, anchorRetention: held}
			first, e := service.acquire(context.Background(), token, ids[0], 0)
			require.NoError(t, e)
			require.NotEmpty(t, first)
			originalRef, originalRecords := held.selected.Snapshot()
			// Component sizing only: this is the existing fixture, not a live
			// handoff or a proposed wire schema. Record payloads exclude
			// storage framing; the existing evidence encoding is measured whole.
			sumProofBytes := func(nodes [][]byte) int {
				total := 0
				for _, node := range nodes {
					total += len(node)
				}
				return total
			}
			retainedBytes := 0
			for _, record := range originalRecords {
				retainedBytes += len(record.Record)
			}
			t.Logf("SP2-22_COMPONENT_SIZE effect=%d hash=%d root=%d applied=%d accountNodes=%d accountBytes=%d dataNodes=%d dataBytes=%d records=%d recordPayloadBytes=%d existingEvidenceBytes=%d",
				len(originalRef.Effect), len(applied.hash), len(applied.root), len(applied.value),
				len(applied.accountProof), sumProofBytes(applied.accountProof), len(applied.dataProof), sumProofBytes(applied.dataProof),
				len(originalRecords), retainedBytes, len(first))
			// On a normal subsequent current-root observation, the one
			// eligible oldest slot must not substitute a missing retained node.
			supplied.actual = laterApplied
			held.missingRecord = applied.root
			missing, e := service.acquire(context.Background(), token, ids[0], 0)
			require.Error(t, e)
			require.Empty(t, missing)
			held.missingRecord = nil
			again, e := service.acquire(context.Background(), token, ids[0], 0)
			require.NoError(t, e)
			require.Equal(t, first, again)
			refAgain, recordsAgain := held.selected.Snapshot()
			require.Equal(t, originalRef, refAgain)
			require.Equal(t, originalRecords, recordsAgain)
		})
		t.Run("first-native-selection-precedes-initial-metachain-capture", func(t *testing.T) {
			// The owning shard has already selected the exact settled source,
			// while the current native account has advanced before the first
			// metachain capture. The test-scoped supplier retains the original.
			oldRetention, oldAnchor := witness.retention, witness.anchorRetention
			retained := &registrationAckSourceObserver{}
			witness.retention, witness.anchorRetention = retained, retained
			localSource.actual = laterApplied
			defer func() {
				witness.retention, witness.anchorRetention = oldRetention, oldAnchor
				localSource.actual = applied
			}()
			localSource.actual.dataProof = nil
			_, err := witness.acquire(context.Background(), token, ids[0], 0)
			require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
			require.Nil(t, retained.selected)
			localSource.actual = laterApplied
			first, err := witness.acquire(context.Background(), token, ids[0], 0)
			require.NoError(t, err)
			require.Equal(t, resultBytes, first)
			refHeld, recordsHeld := retained.selected.Snapshot()
			require.Equal(t, ref, refHeld)
			require.Len(t, recordsHeld, 10+len(applied.accountProof)+len(applied.dataProof))
		})
		t.Run("verified-first-source-remains-readable-after-native-root-advances", func(t *testing.T) {
			// First capture is already R1-verified; the exact immutable origin
			// must remain recoverable from its own retained source paths.
			retained := &registrationAckSourceObserver{}
			witness.retention, witness.anchorRetention = retained, retained
			localSource.actual = applied
			defer func() { localSource.actual = applied }()
			first, err := witness.acquire(context.Background(), token, ids[0], 0)
			require.NoError(t, err)
			firstRef, firstRecords := retained.selected.Snapshot()
			require.Equal(t, resultBytes, first)
			require.Equal(t, ref, firstRef)
			require.Len(t, firstRecords, 10+len(applied.accountProof)+len(applied.dataProof))
			localSource.actual = laterApplied
			held, err := witness.registrationOriginAlreadyHeld(token, selected, laterApplied.hash)
			require.NoError(t, err)
			require.True(t, held)
			held, err = witness.registrationOriginAlreadyHeld(token, selected, applied.hash)
			require.NoError(t, err)
			require.False(t, held)
			second, err := witness.acquire(context.Background(), token, ids[0], 0)
			require.NoError(t, err)
			require.Equal(t, first, second)

			// A lost retained node is an ordinary storage interruption.
			// The independently selected original is not replaced by the
			// newer current native source while the read is unavailable.
			retained.missingRecord = applied.root
			missingResult, err := witness.acquire(context.Background(), token, ids[0], 0)
			require.Error(t, err)
			require.Empty(t, missingResult)
			retained.missingRecord = nil
			recoveredResult, err := witness.acquire(context.Background(), token, ids[0], 0)
			require.NoError(t, err)
			require.Equal(t, first, recoveredResult)
			// A changed owning-shard first selection is an unavailable
			// dependency, not grounds to replace an existing retained origin.
			localSource.first = laterApplied
			_, err = witness.acquire(context.Background(), token, ids[0], 0)
			require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
			localSource.first = applied
			stillHeld, _ := retained.selected.Snapshot()
			require.Equal(t, firstRef, stillHeld)
			secondRef, secondRecords := retained.selected.Snapshot()
			require.Equal(t, firstRef, secondRef)
			require.Equal(t, firstRecords, secondRecords)
			// Missing exact retained metadata, owner input or current journal
			// access can neither displace the hold nor return native evidence.
			retained.refsErr = ErrRegistrationAckUnavailable
			_, err = witness.registrationOriginAlreadyHeld(token, selected, laterApplied.hash)
			require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
			_, err = witness.captureSelectedRegistrationAck(context.Background(), token, selected, false)
			require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
			retained.refsErr = nil
			held, err = witness.registrationOriginAlreadyHeld(nil, selected, laterApplied.hash)
			require.NoError(t, err)
			require.False(t, held)
			missingSelection := selected
			missingSelection.expected = nil
			_, err = witness.registrationOriginAlreadyHeld(token, missingSelection, laterApplied.hash)
			require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
			saved := nativeSource.headers[string(hh)]
			delete(nativeSource.headers, string(hh))
			result, err := witness.acquire(context.Background(), token, ids[0], 0)
			nativeSource.headers[string(hh)] = saved
			require.Error(t, err)
			require.Empty(t, result)
			// The same exact current origin may also lose its carrying
			// header temporarily. The old route and proof checks still
			// deny if neither the native path nor the retained path can
			// supply it.
			localSource.actual = applied
			delete(nativeSource.headers, string(hh))
			result, err = witness.acquire(context.Background(), token, ids[0], 0)
			require.Error(t, err)
			require.Empty(t, result)
			localSource.actual.dataProof = nil
			result, err = witness.acquire(context.Background(), token, ids[0], 0)
			nativeSource.headers[string(hh)] = saved
			require.Error(t, err)
			require.Empty(t, result)
			finalRef, finalRecords := retained.selected.Snapshot()
			require.Equal(t, firstRef, finalRef)
			require.Equal(t, firstRecords, finalRecords)
			require.Zero(t, retained.releaseCalls)
		})
		t.Run("early-source-retention-before-canonical-availability", func(t *testing.T) {
			// This is the actual native committed source item and its valid
			// native account/data proof. Make the already-existing carrying
			// header temporarily unavailable; early retention is not R1.
			retained := &registrationAckSourceObserver{}
			witness.retention, witness.anchorRetention = retained, retained
			// Expected absence/failure of actual dependencies, with no new
			// evidence or retained reference produced by any refusal.
			_, err := (&RegistrationAckWitnessService{}).newRegistrationProofReader()
			require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
			stopped, stop := context.WithCancel(context.Background())
			stop()
			require.ErrorIs(t, witness.captureRegistrationSource(stopped, token, selected, applied), ErrRegistrationAckUnavailable)
			missingRoot := applied
			missingRoot.root = nil
			require.ErrorIs(t, witness.captureRegistrationSource(context.Background(), token, selected, missingRoot), ErrRegistrationAckUnavailable)
			_, err = witness.verifyRegistrationSourceItem(selected, missingRoot)
			require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
			_, err = (&RegistrationAckWitnessService{}).verifyRegistrationSourceItem(selected, applied)
			require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
			missingPath := applied
			missingPath.accountProof = nil
			require.ErrorIs(t, witness.captureRegistrationSource(context.Background(), token, selected, missingPath), ErrRegistrationAckUnavailable)
			savedS := nativeSource.headers[string(applied.hash)]
			delete(nativeSource.headers, string(applied.hash))
			readFault := witness.captureRegistrationSource(context.Background(), token, selected, applied)
			require.ErrorIs(t, readFault, ErrRegistrationAckUnavailable)
			require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(readFault))
			nativeSource.headers[string(applied.hash)] = savedS
			provider.GetBlockInfoCalled = func() common.BlockInfo { return nil }
			require.ErrorIs(t, witness.captureRegistrationSource(context.Background(), token, selected, applied), ErrRegistrationAckUnavailable)
			provider.GetBlockInfoCalled = func() common.BlockInfo { return info }
			localSource.authorityErr = ErrRegistrationAckUnavailable
			require.ErrorIs(t, witness.captureRegistrationSource(context.Background(), token, selected, applied), ErrRegistrationAckUnavailable)
			localSource.authorityErr = nil
			retained.refsErr = ErrRegistrationAckUnavailable
			require.ErrorIs(t, witness.captureRegistrationSource(context.Background(), token, selected, applied), ErrRegistrationAckUnavailable)
			retained.refsErr = nil
			retained.retainErr = ErrRegistrationAckUnavailable
			require.ErrorIs(t, witness.captureRegistrationSource(context.Background(), token, selected, applied), ErrRegistrationAckUnavailable)
			retained.retainErr = nil
			require.Nil(t, retained.selected)
			require.Empty(t, retained.refs)
			delete(nativeSource.headers, string(hh))
			early, err := witness.captureSelectedRegistrationAck(context.Background(), token, selected, true)
			nativeSource.headers[string(hh)] = h
			require.Error(t, err)
			require.Empty(t, early.Consumer)
			require.NotNil(t, retained.selected)
			sourceRef, records := retained.selected.Snapshot()
			require.Equal(t, ref, sourceRef)
			require.Equal(t, dataRetriever.BlockHeaderUnit, records[0].Unit)
			require.Equal(t, applied.hash, records[0].Hash)
			foundRoot := false
			for _, record := range records[1:] {
				require.Equal(t, dataRetriever.UserAccountsUnit, record.Unit)
				require.Equal(t, hasher.Compute(string(record.Record)), record.Hash)
				foundRoot = foundRoot || bytes.Equal(record.Hash, applied.root)
			}
			require.True(t, foundRoot)
			_, err = witness.readRetainedRegistrationSource(selected, nil, applied, applied.root)
			require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
			// The native proof cache with no nodes, and then only the
			// actual main-account path, cannot supply the data path.
			reader, err := witness.newRegistrationProofReader()
			require.NoError(t, err)
			_, err = readRegistrationProofPath(reader, selected, applied, applied.root, host.args.EvidenceBytes)
			require.Error(t, err)
			require.NoError(t, reader.cacheProof(applied.accountProof))
			_, err = readRegistrationProofPath(reader, selected, applied, applied.root, host.args.EvidenceBytes)
			require.Error(t, err)
			t.Run("retained-source-account-decode-keeps-local-cause", func(t *testing.T) {
				completeReader, readErr := witness.newRegistrationProofReader()
				require.NoError(t, readErr)
				require.NoError(t, completeReader.cacheProof(applied.accountProof))
				require.NoError(t, completeReader.cacheProof(applied.dataProof))
				_, readErr = readRegistrationProofPath(completeReader, selected, applied, applied.root, host.args.EvidenceBytes)
				require.NoError(t, readErr)
				cause := errors.New("test-only retained account decoder unavailable")
				fault := vm.DRWALocalRecordFault("retained account decoder", cause)
				original := completeReader.args.Marshaller
				decoder := &r22AccountDecodeUnavailable{Marshalizer: original, failAt: 1, failure: fault}
				completeReader.args.Marshaller = decoder
				_, readErr = readRegistrationProofPath(completeReader, selected, applied, applied.root, host.args.EvidenceBytes)
				require.Equal(t, 1, decoder.calls)
				require.ErrorIs(t, readErr, cause)
				require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(readErr))
			})
			t.Run("c18-retained-source-account-guards", func(t *testing.T) {
				completeReader, readErr := witness.newRegistrationProofReader()
				require.NoError(t, readErr)
				require.NoError(t, completeReader.cacheProof(applied.accountProof))
				require.NoError(t, completeReader.cacheProof(applied.dataProof))
				c18RequireProofPathAccountGuards(t, completeReader, selected, applied, host.args.EvidenceBytes)
			})
			var partial []RegistrationAckRecordSnapshot
			for _, record := range records {
				if record.Unit == dataRetriever.UserAccountsUnit && bytes.Equal(record.Hash, applied.root) {
					continue
				}
				partial = append(partial, record)
			}
			_, err = witness.readRetainedRegistrationSource(selected, partial, applied, applied.root)
			require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
			retained.refsErr = ErrRegistrationAckUnavailable
			_, _, err = witness.acquireRetainedRegistrationSource(token, selected)
			require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
			retained.refsErr = nil
			_, _, err = witness.acquireRetainedRegistrationSource(nil, selected)
			require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
			require.Zero(t, retained.releaseCalls)
			t.Run("projected source record read keeps local cause", func(t *testing.T) {
				_, ioCause := os.ReadFile(filepath.Join(t.TempDir(), "removed-projection-record"))
				require.Error(t, ioCause)
				retained.recordsErr = registrationLocalReadFault("retained projection record", ioCause)
				t.Cleanup(func() { retained.recordsErr = nil })
				fault := witness.captureRegistrationProjectedLinks(context.Background(), token, selected, sourceRef)
				require.ErrorIs(t, fault, ioCause)
				require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(fault))
				require.Zero(t, retained.releaseCalls)
			})
			t.Run("projected owned metachain header read keeps local cause", func(t *testing.T) {
				metaHash := string(selected.target.MetaHash)
				meta, held := nativeSource.headers[metaHash]
				require.True(t, held)
				beforeRef, beforeRecords := retained.selected.Snapshot()
				delete(nativeSource.headers, metaHash)
				defer func() { nativeSource.headers[metaHash] = meta }()
				asked := len(nativeSource.asked)
				fault := witness.captureRegistrationProjectedLinks(context.Background(), token, selected, sourceRef)
				require.ErrorIs(t, fault, storage.ErrKeyNotFound)
				require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(fault))
				require.Contains(t, nativeSource.asked[asked:], "h:"+metaHash)
				afterRef, afterRecords := retained.selected.Snapshot()
				require.Equal(t, beforeRef, afterRef)
				require.Equal(t, beforeRecords, afterRecords)
				require.Zero(t, retained.releaseCalls)
			})
			// One early source per exact LEG, never replaced or promoted.
			require.ErrorIs(t, witness.captureRegistrationSource(context.Background(), token, selected, applied), ErrRegistrationAckUnavailable)
			// The existing worker handles actual native journal/storage
			// unavailability without extending or discarding the exact hold.
			readOutage := errors.New("native source read temporarily unavailable")
			retained.recordsErr = readOutage
			require.Error(t, witness.captureNativeRegistrationLeg(context.Background()))
			retained.recordsErr = nil
			retained.missingRecord = applied.root
			require.Error(t, witness.captureNativeRegistrationLeg(context.Background()))
			retained.missingRecord = nil
			laterMetaHash := f.hash(f.w.MetaHeaders[2])
			heldMeta := nativeSource.headers[string(laterMetaHash)]
			delete(nativeSource.headers, string(laterMetaHash))
			require.Error(t, witness.captureNativeRegistrationLeg(context.Background()))
			nativeSource.headers[string(laterMetaHash)] = heldMeta
			heldH := nativeSource.headers[string(hh)]
			delete(nativeSource.headers, string(hh))
			require.Error(t, witness.captureNativeRegistrationLeg(context.Background()))
			nativeSource.headers[string(hh)] = heldH
			// The final repository still supplies the real account, but a
			// single protected window slot is temporarily unavailable.
			oldRepo := nativeSelection.repository
			fault := &registrationAckFaultAccount{UserAccountHandler: rawAccount.(state.UserAccountHandler), key: nativeOwner.metaLink.slot(b.Nonce - 1), err: readOutage}
			nativeSelection.repository = &stateMock.AccountsRepositoryStub{GetAccountWithBlockInfoCalled: func([]byte, api.AccountQueryOptions) (vmcommon.AccountHandler, common.BlockInfo, error) {
				return fault, finalInfo, nil
			}}
			require.Error(t, witness.captureNativeRegistrationLeg(context.Background()))
			nativeSelection.repository = oldRepo
			_, stillHeld := retained.selected.Snapshot()
			require.Equal(t, records, stillHeld)
			// Further bounded native dependency interruptions through the same
			// worker: no altered proofs, synthesized headers, or authority.
			retained.missingRecord = applied.hash
			require.Error(t, witness.captureNativeRegistrationLeg(context.Background()))
			retained.missingRecord = nil
			originalIntegrity := host.args.Reader.integrity
			for _, header := range []data.HeaderHandler{s, h, f.metas[0]} {
				host.args.Reader.integrity = &r22HeaderIntegrityUnavailable{HeaderIntegrityVerifier: originalIntegrity, nonce: header.GetNonce(), shard: header.GetShardID(), failure: readOutage}
				require.Error(t, witness.captureNativeRegistrationLeg(context.Background()))
				host.args.Reader.integrity = originalIntegrity
			}
			markedOutage := vm.DRWALocalRecordFault("native header or proof verifier unavailable", readOutage)
			pendingHCause := errors.New("pending H proof")
			for _, fault := range []struct {
				name   string
				header data.HeaderHandler
			}{
				{"executed-source", s}, {"carrying-shard", h}, {"projection-meta", f.metas[0]},
			} {
				t.Run("projected-"+fault.name+"-header-read", func(t *testing.T) {
					host.args.Reader.integrity = &r22HeaderIntegrityUnavailable{HeaderIntegrityVerifier: originalIntegrity, nonce: fault.header.GetNonce(), shard: fault.header.GetShardID(), failure: markedOutage}
					projectedFault := witness.captureRegistrationProjectedLinks(context.Background(), token, selected, sourceRef)
					host.args.Reader.integrity = originalIntegrity
					require.ErrorIs(t, projectedFault, readOutage)
					require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(projectedFault))
				})
			}
			originalProofs := host.args.Reader.proofs
			host.args.Reader.proofs = &r22SigningSetUnavailable{InterceptedHeaderSigVerifier: originalProofs, failure: readOutage}
			require.Error(t, witness.captureNativeRegistrationLeg(context.Background()))
			host.args.Reader.proofs = originalProofs
			t.Run("projected-proof-signing-set-read", func(t *testing.T) {
				host.args.Reader.proofs = &r22SigningSetUnavailable{InterceptedHeaderSigVerifier: originalProofs, failure: markedOutage}
				projectedProofFault := witness.captureRegistrationProjectedLinks(context.Background(), token, selected, sourceRef)
				host.args.Reader.proofs = originalProofs
				require.ErrorIs(t, projectedProofFault, readOutage)
				require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(projectedProofFault))
			})
			repeated := &r22SlotReadUnavailable{UserAccountHandler: rawAccount.(state.UserAccountHandler), key: nativeOwner.metaLink.slot(f.metas[0].Nonce), failure: readOutage}
			nativeSelection.repository = &stateMock.AccountsRepositoryStub{GetAccountWithBlockInfoCalled: func([]byte, api.AccountQueryOptions) (vmcommon.AccountHandler, common.BlockInfo, error) {
				return repeated, finalInfo, nil
			}}
			require.Error(t, witness.captureNativeRegistrationLeg(context.Background()))
			nativeSelection.repository = oldRepo
			retained.recordReads, retained.failRecordRead, retained.recordsErr = 0, 2, readOutage
			require.Error(t, witness.captureNativeRegistrationLeg(context.Background()))
			retained.failRecordRead, retained.recordsErr = 0, nil
			// A finite configured evidence budget can be insufficient for
			// the already-held native node set; restoration permits retry.
			oldLimit := host.args.EvidenceBytes
			host.args.EvidenceBytes = 1
			require.Error(t, witness.captureNativeRegistrationLeg(context.Background()))
			host.args.EvidenceBytes = oldLimit
			// A native data path may lose one of its already-held nodes;
			// the real reader must refuse without replacing the hold.
			if len(applied.dataProof) > 1 {
				retained.missingRecord = hasher.Compute(string(applied.dataProof[len(applied.dataProof)-1]))
				require.Error(t, witness.captureNativeRegistrationLeg(context.Background()))
				retained.missingRecord = nil
			}
			nativeCodec := host.args.Reader.accounts.args.Marshaller
			for _, at := range []int{1, 2} {
				host.args.Reader.accounts.args.Marshaller = &r22AccountDecodeUnavailable{Marshalizer: nativeCodec, failAt: at, failure: readOutage}
				require.Error(t, witness.captureNativeRegistrationLeg(context.Background()))
				host.args.Reader.accounts.args.Marshaller = nativeCodec
			}
			for _, fault := range []struct {
				name       string
				hErr, mErr error
			}{
				{"pending-H-local-M",
					vm.DRWAWorkPending(pendingHCause), vm.DRWALocalRecordFault("M proof", readOutage)},
				{"wrapped-pending-H-local-M",
					fmt.Errorf("H decoder: %w", vm.DRWAWorkPending(pendingHCause)), vm.DRWALocalRecordFault("M proof", readOutage)},
				{"local-H-local-M",
					vm.DRWALocalRecordFault("H proof", errors.New("local H proof")), vm.DRWALocalRecordFault("M proof", readOutage)},
			} {
				t.Run(fault.name, func(t *testing.T) {
					beforeRef, beforeRecords := retained.selected.Snapshot()
					beforeQueue := append([]RegistrationAckReferenceSnapshot(nil), retained.refs...)
					proofDecode := &y11DualProofDecodeUnavailable{Marshalizer: nativeCodec, first: fault.hErr, second: fault.mErr}
					host.args.Reader.accounts.args.Marshaller = proofDecode
					proofFault := witness.captureRegistrationProjectedLinks(context.Background(), token, selected, sourceRef)
					host.args.Reader.accounts.args.Marshaller = nativeCodec
					require.Equal(t, 2, proofDecode.calls)
					require.ErrorIs(t, proofFault, readOutage)
					require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(proofFault))
					if fault.name == "pending-H-local-M" || fault.name == "wrapped-pending-H-local-M" {
						require.ErrorIs(t, proofFault, pendingHCause)
						require.NotErrorIs(t, proofFault, vm.ErrDRWANativeWorkPending)
					}
					afterRef, afterRecords := retained.selected.Snapshot()
					require.Equal(t, beforeRef, afterRef)
					require.Equal(t, beforeRecords, afterRecords)
					require.Equal(t, beforeQueue, retained.refs)
					if fault.name == "local-H-local-M" {
						require.ErrorIs(t, proofFault, fault.hErr)
						require.ErrorIs(t, proofFault, fault.mErr)
					}
				})
			}
			for _, fault := range []struct {
				name       string
				hErr, mErr error
				wantClass  vm.DRWAErrorClass
				wantMarker error
			}{
				{"both-native-proofs-pending", vm.DRWAWorkPending(pendingHCause),
					vm.DRWAWorkPending(errors.New("pending M proof")), vm.DRWAPending, vm.ErrDRWANativeWorkPending},
				{"both-native-proofs-deterministic", ErrRegistrationAckUnavailable,
					ErrRegistrationAckUnavailable, vm.DRWADeterministic, ErrRegistrationAckUnavailable},
			} {
				t.Run(fault.name, func(t *testing.T) {
					beforeRef, beforeRecords := retained.selected.Snapshot()
					beforeQueue := append([]RegistrationAckReferenceSnapshot(nil), retained.refs...)
					proofDecode := &y11DualProofDecodeUnavailable{Marshalizer: nativeCodec, first: fault.hErr, second: fault.mErr}
					host.args.Reader.accounts.args.Marshaller = proofDecode
					proofFault := witness.captureRegistrationProjectedLinks(context.Background(), token, selected, sourceRef)
					host.args.Reader.accounts.args.Marshaller = nativeCodec
					require.Equal(t, 2, proofDecode.calls, "both encoded H/M proofs must be read")
					require.ErrorIs(t, proofFault, fault.wantMarker)
					require.Equal(t, fault.wantClass, vm.ClassOfDRWAError(proofFault))
					if fault.wantClass == vm.DRWAPending {
						require.ErrorIs(t, proofFault, pendingHCause)
					}
					afterRef, afterRecords := retained.selected.Snapshot()
					require.Equal(t, beforeRef, afterRef)
					require.Equal(t, beforeRecords, afterRecords)
					require.Equal(t, beforeQueue, retained.refs)
				})
			}
			t.Run("c18-projected-proof-decode-classes", func(t *testing.T) {
				c18RequireProofDecodeClasses(t, witness, token, selected, sourceRef, retained,
					func(m marshal.Marshalizer) { host.args.Reader.accounts.args.Marshaller = m }, nativeCodec)
			})
			oldFlags := host.args.Reader.accounts.args.EnableEpochsHandler
			host.args.Reader.accounts.args.EnableEpochsHandler = nil
			require.Error(t, witness.captureNativeRegistrationLeg(context.Background()))
			host.args.Reader.accounts.args.EnableEpochsHandler = oldFlags
			_, notExtended := retained.selected.Snapshot()
			require.Equal(t, records, notExtended)
			// H and M are native and proofed, but M+2 is still unavailable.
			// The existing settlement producer may hold this exact pair only;
			// neither that pair nor the early root establishes full R1.
			successorHash := f.hash(f.w.MetaHeaders[2])
			successorProof := nativeSource.proofs[string(successorHash)]
			delete(nativeSource.proofs, string(successorHash))
			require.ErrorIs(t, witness.captureRegistrationProjectedLinks(stopped, token, selected, sourceRef), ErrRegistrationAckUnavailable)
			hProof := nativeSource.proofs[string(hh)]
			delete(nativeSource.proofs, string(hh))
			readFault = witness.captureRegistrationProjectedLinks(context.Background(), token, selected, sourceRef)
			require.ErrorIs(t, readFault, ErrRegistrationAckUnavailable)
			require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(readFault))
			nativeSource.proofs[string(hh)] = hProof
			mHash := f.hash(f.w.MetaHeaders[0])
			mProof := nativeSource.proofs[string(mHash)]
			delete(nativeSource.proofs, string(mHash))
			readFault = witness.captureRegistrationProjectedLinks(context.Background(), token, selected, sourceRef)
			require.ErrorIs(t, readFault, ErrRegistrationAckUnavailable)
			require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(readFault))
			nativeSource.proofs[string(mHash)] = mProof
			savedB := nativeSource.headers[string(bh)]
			delete(nativeSource.headers, string(bh))
			readFault = witness.captureRegistrationProjectedLinks(context.Background(), token, selected, sourceRef)
			require.ErrorIs(t, readFault, ErrRegistrationAckUnavailable)
			require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(readFault))
			nativeSource.headers[string(bh)] = savedB
			t.Run("c18-projected-owned-proof-reads", func(t *testing.T) {
				c18RequireOwnedProofReads(t, witness, token, selected, sourceRef, retained, mHash)
			})
			localSource.authorityErr = ErrRegistrationAckUnavailable
			require.ErrorIs(t, witness.captureRegistrationProjectedLinks(context.Background(), token, selected, sourceRef), ErrRegistrationAckUnavailable)
			localSource.authorityErr = nil
			retained.retainErr = ErrRegistrationAckUnavailable
			require.ErrorIs(t, witness.captureRegistrationProjectedLinks(context.Background(), token, selected, sourceRef), ErrRegistrationAckUnavailable)
			retained.retainErr = nil
			_, noProjection := retained.selected.Snapshot()
			require.Equal(t, records, noProjection)
			t.Run("encoded H proof over configured size bound refuses projection", func(t *testing.T) {
				require.Positive(t, len(hProof.GetAggregatedSignature()))
				maxSignature := len(hProof.GetAggregatedSignature()) - 1
				originalSizes := host.link.sizes
				host.link.sizes = &testscommon.FieldsSizeCheckerMock{IsProofSizeValidCalled: func(proof data.HeaderProofHandler) bool {
					return len(proof.GetAggregatedSignature()) <= maxSignature
				}}
				defer func() { host.link.sizes = originalSizes }()
				err := witness.captureRegistrationProjectedLinks(context.Background(), token, selected, sourceRef)
				require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
				require.Equal(t, vm.DRWADeterministic, vm.ClassOfDRWAError(err))
				_, after := retained.selected.Snapshot()
				require.Equal(t, noProjection, after)
			})
			t.Run("M signing set outage keeps cause before projection write", func(t *testing.T) {
				cause := errors.New("SYNTHETIC-FIXTURE: M signing set read failed")
				originalProofs := host.args.Reader.proofs
				fault := &y05MetaSigningSetFault{InterceptedHeaderSigVerifier: originalProofs,
					failure: vm.DRWALocalRecordFault("M signing set", cause)}
				host.args.Reader.proofs = fault
				defer func() { host.args.Reader.proofs = originalProofs }()
				err := witness.captureRegistrationProjectedLinks(context.Background(), token, selected, sourceRef)
				require.ErrorIs(t, err, cause)
				require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
				require.Equal(t, 1, fault.calls)
				_, after := retained.selected.Snapshot()
				require.Equal(t, noProjection, after)
			})
			// C18 R58 coverage: the bounded link window search, and a
			// projection another capture retained after this one's first read.
			t.Run("c18-projection-window-bounds", func(t *testing.T) {
				c18RequireProjectionWindowBounds(t, witness, token, selected, sourceRef, retained, records, f.metas[0].Nonce)
			})
			t.Run("c18-projection-retained-concurrently", func(t *testing.T) {
				c18RequireConcurrentProjectionNoop(t, witness, token, selected, sourceRef, retained, records)
			})
			// The genuine settlement worker processes the retained LEG and
			// refuses the other five not-yet-available source items.
			require.ErrorIs(t, witness.captureNativeRegistrationLeg(context.Background()), ErrRegistrationAckUnavailable)
			_, projected := retained.selected.Snapshot()
			require.Len(t, projected, len(records)+4)
			require.NoError(t, witness.captureRegistrationProjectedLinks(context.Background(), token, selected, sourceRef))
			_, unchanged := retained.selected.Snapshot()
			require.Equal(t, projected, unchanged)
			_, _, err = witness.acquireRetainedRegistrationSource(token, selected)
			require.Error(t, err)
			nativeSource.proofs[string(successorHash)] = successorProof
			// When the actual native route becomes available, reconstruct
			// only from the exact retained source and verify it with the
			// unchanged complete native R1 consumer.
			w, recovered, err := witness.acquireRetainedRegistrationSource(token, selected)
			require.NoError(t, err)
			require.Equal(t, applied.hash, recovered.hash)
			require.Equal(t, applied.root, recovered.root)
			require.Equal(t, selected.expected, recovered.value)
			// Round 57: a candidate failure of this node is never the content
			// refusal. A missing trie node at every read of the selected
			// account is node-local; a pending read stays pending; a
			// candidate refused on content grounds stays the refusal.
			r57RetainedSourceClasses(t, witness, token, selected)
			window := &committedMetaLinkWindow{window: nativeOwner.metaLink, account: selected.account}
			value, err := host.args.Reader.readR1(selected.target.MetaHash, core.MetachainShardId, selected.target.Shard, recovered.hash, selected.key, w,
				host.args.EvidenceBytes, window, host.link.shards, host.link.sizes)
			require.NoError(t, err)
			require.Equal(t, selected.expected, value)
			// The live-source component observes the genuine newer native
			// root, but R1 has not yet carried it. The private acquisition
			// must use the retained original only after its full R1 check.
			localSource.actual = laterApplied
			localSource.actual.dataProof = nil // expected unavailable current source dependency
			unavailable, err := witness.acquire(context.Background(), token, ids[0], 0)
			require.Error(t, err)
			require.Empty(t, unavailable)
			require.Zero(t, retained.releaseCalls)
			localSource.actual = laterApplied
			result, err := witness.acquire(context.Background(), token, ids[0], 0)
			localSource.actual = applied
			require.NoError(t, err)
			require.NotEmpty(t, result)
			require.Equal(t, resultBytes, result)
			require.Zero(t, retained.releaseCalls)
		})
		t.Run("private-native-acquisition-unavailable-dependencies", func(t *testing.T) {
			// Reuse the actual committed registration and native verifier
			// fixture above. A missing dependency may neither return an
			// observation nor create a new retained LEG. No new proof or
			// transaction is generated by these cases.
			refused := &registrationAckObservedSelection{}
			witness.retention, witness.anchorRetention = refused, refused
			assertUnavailable := func(ctx context.Context, selectedToken, selectedEffect []byte) {
				result, err := witness.acquire(ctx, selectedToken, selectedEffect, 0)
				require.Error(t, err)
				require.Empty(t, result)
				require.Nil(t, refused.selected)
				require.Zero(t, refused.releaseCalls)
			}
			stopped, stop := context.WithCancel(context.Background())
			stop()
			assertUnavailable(stopped, token, ids[0])
			localSource.authorityErr = ErrRegistrationAckUnavailable
			assertUnavailable(context.Background(), token, ids[0])
			localSource.authorityErr = nil
			refused.refsErr = ErrRegistrationAckUnavailable
			assertUnavailable(context.Background(), token, ids[0])
			refused.refsErr = nil
			assertUnavailable(context.Background(), nil, ids[0])
			assertUnavailable(context.Background(), token, nil)

			// A native marshal outage must refuse the exact original read;
			// no alternate source is supplied, and the retained set stays empty.
			originalMarshal := nativeOwner.args.Marshaller
			nativeOwner.args.Marshaller = &r22HeaderMarshalUnavailable{Marshalizer: originalMarshal, header: h, failure: errors.New("native header encoding unavailable")}
			assertUnavailable(context.Background(), token, ids[0])
			nativeOwner.args.Marshaller = originalMarshal
			fault := &registrationAckFaultAccount{UserAccountHandler: rawAccount.(state.UserAccountHandler), key: nativeOwner.metaLink.slot(b.Nonce - 3), err: errors.New("native link slot unavailable")}
			oldRepo := nativeSelection.repository
			nativeSelection.repository = &stateMock.AccountsRepositoryStub{GetAccountWithBlockInfoCalled: func([]byte, api.AccountQueryOptions) (vmcommon.AccountHandler, common.BlockInfo, error) {
				return fault, finalInfo, nil
			}}
			assertUnavailable(context.Background(), token, ids[0])
			nativeSelection.repository = oldRepo
			// Source-record loss is observed through native storage, not a
			// caller-supplied witness. The original canonical reader remains
			// unchanged, and missing material never becomes evidence.
			for _, headerHash := range [][]byte{bh, applied.hash, hh, f.hash(f.w.MetaHeaders[0])} {
				saved := nativeSource.headers[string(headerHash)]
				require.NotNil(t, saved)
				delete(nativeSource.headers, string(headerHash))
				_, err := witness.acquireNativeWitness(selected, applied)
				nativeSource.headers[string(headerHash)] = saved
				require.Error(t, err)
			}
			for _, proofHash := range [][]byte{hh, f.hash(f.w.MetaHeaders[0]), f.hash(f.w.MetaHeaders[1])} {
				saved := nativeSource.proofs[string(proofHash)]
				require.NotNil(t, saved)
				delete(nativeSource.proofs, string(proofHash))
				_, err := witness.acquireNativeWitness(selected, applied)
				nativeSource.proofs[string(proofHash)] = saved
				require.Error(t, err)
			}
			require.Nil(t, refused.selected)
			require.Zero(t, refused.releaseCalls)
		})
		t.Run("retention-refuses-missing-native-material", func(t *testing.T) {
			for _, fault := range []struct {
				name  string
				alter func(*selectedRegistrationAck, *canonicalResultWitness)
			}{
				{"envelope", func(s *selectedRegistrationAck, _ *canonicalResultWitness) { s.expected = nil }},
				{"LEG", func(s *selectedRegistrationAck, _ *canonicalResultWitness) { s.target.Shard++ }},
				{"history-slot", func(s *selectedRegistrationAck, _ *canonicalResultWitness) { s.target.Leg = 3 }},
				{"bounded-history-item", func(s *selectedRegistrationAck, _ *canonicalResultWitness) {
					s.key = make([]byte, effects.codec.maxBytes+1)
				}},
				{"consumer-B", func(_ *selectedRegistrationAck, w *canonicalResultWitness) { w.Consumer = nil }},
				{"executed-S", func(_ *selectedRegistrationAck, w *canonicalResultWitness) { w.Account.ExecutedHeader = nil }},
				{"carrying-H", func(_ *selectedRegistrationAck, w *canonicalResultWitness) { w.Account.Header = nil }},
				{"meta-proof-list", func(_ *selectedRegistrationAck, w *canonicalResultWitness) { w.MetaProofs = nil }},
				{"meta-header", func(_ *selectedRegistrationAck, w *canonicalResultWitness) {
					w.MetaHeaders = append([][]byte(nil), w.MetaHeaders...)
					w.MetaHeaders[0] = nil
				}},
				{"stale-B-nonce", func(s *selectedRegistrationAck, _ *canonicalResultWitness) { s.target.MetaNonce++ }},
			} {
				t.Run(fault.name, func(t *testing.T) {
					refused := &registrationAckObservedSelection{}
					witness.retention, witness.anchorRetention = refused, refused
					badSelection, missing := selected, verified
					fault.alter(&badSelection, &missing)
					require.Error(t, witness.retainSelectionWithMode(token, badSelection, applied, missing, true))
					require.Nil(t, refused.selected)
					require.Zero(t, refused.releaseCalls)
				})
			}
			refused := &registrationAckObservedSelection{}
			witness.retention, witness.anchorRetention = refused, refused
			refused.refsErr = ErrRegistrationAckUnavailable
			require.ErrorIs(t, witness.retainSelectionWithMode(token, selected, applied, verified, true), ErrRegistrationAckUnavailable)
			refused.refsErr = nil
			domainBytes = nil
			require.Error(t, witness.retainSelectionWithMode(token, selected, applied, verified, true))
			domainBytes = bytes.Clone(sp232Domain)
			require.Nil(t, refused.selected)
		})
		t.Run("original-native-consumer-finality-owns-last-use", func(t *testing.T) {
			// Production uses a separate final-state API adapter, not the
			// mutable processing adapter. Reopen the same native trie backing
			// through an independently recreated read-only final view.
			finalTrie, e := store.GetTrie(metaRoot)
			require.NoError(t, e)
			finalArgs, _ := qualContainmentArgs(t)
			finalArgs.Trie = finalTrie
			finalAccounts, e := state.NewAccountsDB(finalArgs)
			require.NoError(t, e)
			finalView, e := state.NewAccountsDBApi(finalAccounts, provider)
			require.NoError(t, e)
			t.Cleanup(func() { require.NoError(t, finalView.Close()) })
			finalRepo, e := state.NewAccountsRepository(state.ArgsAccountsRepository{FinalStateAccountsWrapper: finalView,
				CurrentStateAccountsWrapper: finalView, HistoricalStateAccountsWrapper: finalView})
			require.NoError(t, e)
			nativeSelection.repository = finalRepo
			journal := &registrationAckReleaseObserver{}
			journal.refs = []RegistrationAckReferenceSnapshot{privateRef}
			witness.retention, witness.anchorRetention = journal, journal
			require.NoError(t, witness.ReconcileRegistrationAckRetention())
			require.Zero(t, journal.releaseCalls)

			// The native owner, not the evidence, supplies the actual next B.
			// Its predecessor is retained in the normal native journal.
			next := &block.MetaBlockV3{Nonce: b.Nonce + 1, Round: b.Round + 1, Epoch: b.Epoch,
				ChainID: bytes.Clone(b.ChainID), PrevHash: bh, PrevRandSeed: bytes.Clone(b.RandSeed), RandSeed: []byte{33}}
			nextRaw := f.encode(t, next)
			nextHash := f.hash(nextRaw)
			require.NoError(t, nativeOwner.BeginBlock(next, nextHash))
			effects.args.Evidence = host
			t.Cleanup(func() { effects.args.Evidence = &registrationAckNoEvidence{} })
			progress, e := effects.Acknowledge(ids[0], 0, resultBytes, 35)
			require.NoError(t, e)
			require.Equal(t, uint64(5), progress.Remaining)
			nativeOwner.EndBlock(true)
			postRoot, e := store.Commit()
			require.NoError(t, e)
			// Even a committed execution is not the finalized source until the
			// independent native final coordinate advances.
			require.NoError(t, witness.ReconcileRegistrationAckRetention())
			require.Zero(t, journal.releaseCalls)
			result := &block.MetaExecutionResult{ExecutionResult: &block.BaseMetaExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
				HeaderHash: nextHash, HeaderNonce: next.Nonce, HeaderRound: next.Round, HeaderEpoch: next.Epoch, RootHash: postRoot}}}
			nativeSource.headers[string(nextHash)] = next
			nativeSource.results[string(nextHash)] = f.encode(t, result)
			nativeSource.resultEpoch[string(nextHash)] = next.Epoch
			info = holders.NewBlockInfo(nextHash, next.Nonce, postRoot)
			// Defensive owner and store refusals against the actual committed
			// component reference; none can release it or write history.
			var absent *RegistrationAckWitnessService
			require.NoError(t, absent.ReconcileRegistrationAckRetention())
			domainBytes = nil
			require.Error(t, witness.ReconcileRegistrationAckRetention())
			domainBytes = bytes.Clone(sp232Domain)
			for _, fault := range []struct {
				name  string
				alter func(*RegistrationAckReferenceSnapshot)
			}{
				{"missing-consumer", func(r *RegistrationAckReferenceSnapshot) { r.Consumer = nil }},
				{"wrong-kind-of-native-commitment", func(r *RegistrationAckReferenceSnapshot) { r.Consumer = bytes.Clone(r.Outcome) }},
				{"missing-registration", func(r *RegistrationAckReferenceSnapshot) { r.Token = nil }},
			} {
				t.Run(fault.name, func(t *testing.T) {
					bad := privateRef
					fault.alter(&bad)
					journal.refs = []RegistrationAckReferenceSnapshot{bad}
					require.ErrorIs(t, witness.ReconcileRegistrationAckRetention(), ErrRegistrationAckUnavailable)
					require.Zero(t, journal.releaseCalls)
				})
			}
			journal.refs = []RegistrationAckReferenceSnapshot{privateRef}
			nativeSelection.repository = &stateMock.AccountsRepositoryStub{GetAccountWithBlockInfoCalled: func([]byte, api.AccountQueryOptions) (vmcommon.AccountHandler, common.BlockInfo, error) {
				return nil, nil, ErrRegistrationAckUnavailable
			}}
			require.ErrorIs(t, witness.ReconcileRegistrationAckRetention(), ErrRegistrationAckUnavailable)
			nativeSelection.repository = finalRepo
			journal.releaseErr = ErrRegistrationAckUnavailable
			require.ErrorIs(t, witness.ReconcileRegistrationAckRetention(), ErrRegistrationAckUnavailable)
			journal.releaseErr = nil
			require.Zero(t, journal.releaseCalls)
			require.Len(t, journal.refs, 1)
			// Lose the current coordinate at the final release boundary,
			// after the actual native account and completed slot were read.
			reads := 0
			provider.GetBlockInfoCalled = func() common.BlockInfo {
				reads++
				if reads == 4 {
					return nil
				}
				return info
			}
			require.ErrorIs(t, witness.ReconcileRegistrationAckRetention(), ErrRegistrationAckUnavailable)
			require.Equal(t, 4, reads)
			require.Zero(t, journal.releaseCalls)
			require.Len(t, journal.refs, 1)
			provider.GetBlockInfoCalled = func() common.BlockInfo { return info }
			require.NoError(t, witness.ReconcileRegistrationAckRetention())
			require.Equal(t, 1, journal.releaseCalls)
			require.Empty(t, journal.refs)
			require.NoError(t, witness.ReconcileRegistrationAckRetention())
			require.Equal(t, 1, journal.releaseCalls)
		})
	})
}

func TestRegistrationAckSelectionUnavailableRepository(t *testing.T) {
	// Constructor rejects missing native owners without consulting a repository.
	dependency := errors.New("native final state unavailable")
	repo := &stateMock.AccountsRepositoryStub{GetAccountWithBlockInfoCalled: func([]byte, api.AccountQueryOptions) (vmcommon.AccountHandler, common.BlockInfo, error) {
		t.Fatal("repository consulted without a native readiness owner")
		return nil, nil, dependency
	}}
	_, err := NewRegistrationAckSelection(nil, nil, repo, &testscommon.BlockInfoProviderStub{})
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	_, err = (*RegistrationAckSelection)(nil).Select(nil, nil, 0)
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
}

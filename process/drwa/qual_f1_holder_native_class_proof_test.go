package drwa

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/mock"
	"github.com/multiversx/mx-chain-core-go/hashing/sha256"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/dataRetriever/blockchain"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Labelled existing SP2-22 unit canonical-result premises. These are not an
// accepted programme inventory, actual historical producer or real price.
// The expected candidates are computed from the known fixture operations,
// not supplied by the current physical heads at the read boundary.
type f1NativeHolderHistoryFixture struct {
	first              map[string]bool
	retained           map[string]holderCanonicalHead
	promotions         map[string]pendingFinalCandidate
	predecessor, root  []byte
	verifiedPromotions int
}

func (h *f1NativeHolderHistoryFixture) IsInterfaceNil() bool { return h == nil }
func (h *f1NativeHolderHistoryFixture) VerifyFirstHolderRecord(_ *HeaderTimeContext, key, parent, root []byte) error {
	if !h.first[string(key)] || !bytes.Equal(parent, h.predecessor) || !bytes.Equal(root, h.root) {
		return ErrHolderDecisionAdmission
	}
	return nil
}
func (h *f1NativeHolderHistoryFixture) RetainedHolderRecord(_ *HeaderTimeContext, key, parent, root []byte) (NativeHolderCanonicalHead, error) {
	expected, ok := h.retained[string(key)]
	if !ok || !bytes.Equal(parent, h.predecessor) || !bytes.Equal(root, h.root) {
		return NativeHolderCanonicalHead{}, ErrHolderDecisionAdmission
	}
	return NativeHolderCanonicalHead{Version: bytes.Clone(expected.version), Commitment: bytes.Clone(expected.commitment), Origin: bytes.Clone(expected.origin)}, nil
}
func (h *f1NativeHolderHistoryFixture) HolderDecisionOriginAuthority(*HeaderTimeContext, []byte, NativeHolderCanonicalHead) (NativeHolderOriginAuthority, error) {
	// No real current certificate authority is supplied by this fixture.
	return NativeHolderOriginAuthority{}, ErrHolderDecisionAdmission
}
func (h *f1NativeHolderHistoryFixture) VerifyHolderPromotion(key []byte, version uint64, predecessor, body, origin, evidence []byte) error {
	p, ok := h.promotions[string(key)]
	if !ok || p.version != version || !bytes.Equal(p.predecessor, predecessor) || !bytes.Equal(p.body, body) ||
		!bytes.Equal(p.origin, origin) || len(evidence) != 32 {
		return ErrHolderDecisionAdmission
	}
	h.verifiedPromotions++
	return nil
}

// Labelled native component source: actual unit canonical objects are read
// by the existing F3 fixture; no accepted retention service is simulated.
type f1NativeHolderHistorySourceFixture struct {
	*f1NativeHolderHistoryFixture
	*sp222Source
}

func (f *f1NativeHolderHistorySourceFixture) IsInterfaceNil() bool { return f == nil }
func (f *f1NativeHolderHistorySourceFixture) RetainNativeRecord(dataRetriever.UnitType, uint32, uint32, []byte, []byte, ...[]byte) error {
	return ErrFinalityImport
}
func (f *f1NativeHolderHistorySourceFixture) ReleaseNativeRecord(dataRetriever.UnitType, []byte, []byte) error {
	return ErrFinalityImport
}

// SP2-22/23 (R22) / SP2-38 (R38) supply this history interface.
// This fixture does not implement NativeHolderSuccessHistorySource.
var _ NativeHolderHistorySource = (*f1NativeHolderHistorySourceFixture)(nil)

// The resource/price owner supplies holderNativeResourceOwner. This
// component quote fixture does not establish original execution or
// association-retention resources.
var _ holderNativeResourceOwner = (*f1NativeHolderResourceFixture)(nil)

type f1NativeHolderResourceFixture struct {
	gas              uint64
	calls            int
	unavailable      bool
	quoted           []holderNativeResourceQuote
	changeAfterQuote bool
	changed          bool
}

func (r *f1NativeHolderResourceFixture) IsInterfaceNil() bool { return r == nil }
func (r *f1NativeHolderResourceFixture) HolderFinalizationGas(int, int) uint64 {
	if r.changed {
		return r.gas + 1 // labelled unit tariff change, not a real price
	}
	return r.gas
}
func (r *f1NativeHolderResourceFixture) VerifyHolderWriteReserve(_ *HeaderTimeContext, _ HolderDecisionView, q holderNativeResourceQuote) error {
	r.calls++
	if r.unavailable || (len(q.lengths) != 1 && len(q.lengths) != 2) || q.registered < 0 || len(q.costs) != len(q.lengths) {
		return ErrHolderDecisionAdmission
	}
	var gas uint64
	for i, length := range q.lengths {
		if length <= 0 || length > holderSyntheticRecordBytes || q.costs[i] != r.gas {
			return ErrHolderDecisionAdmission
		}
		gas += q.costs[i]
	}
	if gas != q.total {
		return ErrHolderDecisionAdmission
	}
	r.quoted = append(r.quoted, q)
	r.changed = r.changeAfterQuote
	return nil
}

// This labelled unavailable policy supplies no current eligibility fact,
// class approval or actual deployment authority.
// SP2-26/27/38/72/78 supply the competent current policy. This fixture
// explicitly models unavailable holderNativePolicyFacts; neither current
// enrollment nor C01 selected-profile capability is provided.
var _ holderNativePolicyFacts = (*f1NativeHolderPolicyUnavailable)(nil)

type f1NativeHolderPolicyUnavailable struct{}

func (r *f1NativeHolderPolicyUnavailable) IsInterfaceNil() bool { return r == nil }
func (r *f1NativeHolderPolicyUnavailable) SourceMustRemainEligible(*HeaderTimeContext, []byte, uint64, []byte) (bool, error) {
	return false, ErrHolderDecisionAdmission
}

func TestQualF1NativeHolderClassActualProof(t *testing.T) {
	for _, fixture := range []struct {
		class HolderDecisionClass
		shard uint32
	}{{HolderEligibilityDecision, 1}, {HolderFinancialCrimeDecision, 0}} {
		t.Run(string(fixture.class), func(t *testing.T) {
			f1NativeHolderClassActualProof(t, fixture.class, fixture.shard)
		})
	}
}

func f1NativeHolderClassActualProof(t *testing.T, class HolderDecisionClass, shard uint32) {
	t.Helper()
	w := sp241SNewOn(t, shard, "preserve-and-close", "OPEN")
	account, err := w.n.store.LoadAccount(w.holder)
	require.NoError(t, err)
	require.NoError(t, w.n.store.SaveAccount(account))
	// Two distinct ordinary native EOAs in the same executing shard.
	second := bytes.Clone(w.holder)
	second[0]++
	require.Equal(t, w.n.shard, w.n.coord.ComputeId(second))
	account, err = w.n.store.LoadAccount(second)
	require.NoError(t, err)
	require.NoError(t, w.n.store.SaveAccount(account))
	w.commit()
	a, in := w.admission(false)
	// Reuse the exact F05 codec owner when installing the actual F07 current
	// binding, just as the classified factory does.
	admissionArgs := a.args
	admissionArgs.Marshaller, admissionArgs.Hasher = w.setup.args.Marshaller, w.setup.args.Hasher
	a, err = NewHolderDecisionAdmission(admissionArgs)
	require.NoError(t, err)
	clock, flags := qualHeaderTimeOwnerAndFlags(t)
	flags.IsFlagEnabledInEpochCalled = func(flag core.EnableEpochFlag, _ uint32) bool { return flag == common.SupernovaFlag }
	require.NoError(t, a.SetHeaderTimeSource(qualClockSource(clock, w.n.store)))
	require.NoError(t, a.SetAuthority(in)) // existing labelled unit certificate premise
	require.NoError(t, a.SetPlane(in))
	require.NoError(t, a.SetFence(in))
	n := newSP222Node(t, w.n.shard, true)
	n.store = w.n.store
	args := n.imp.args
	args.Accounts, args.Marshaller, args.Hasher = n.store, a.args.Marshaller, a.args.Hasher
	history := &f1NativeHolderHistoryFixture{first: make(map[string]bool), retained: make(map[string]holderCanonicalHead), promotions: make(map[string]pendingFinalCandidate)}
	resources := &f1NativeHolderResourceFixture{gas: n.class.gas}
	writer, err := NewHolderNativeWriter(a)
	require.NoError(t, err)
	domainReads := 0
	domainAvailable := true
	domain := a.codec.hasher.Compute("labelled fixture deployment identity")
	args.HolderPriorDomain = func() []byte {
		domainReads++
		if !domainAvailable {
			return nil
		}
		return domain
	}
	historySource := &f1NativeHolderHistorySourceFixture{f1NativeHolderHistoryFixture: history, sp222Source: n.src}
	require.NoError(t, writer.BindNativeRecordOwners(historySource, resources, &f1NativeHolderPolicyUnavailable{}))
	require.NoError(t, a.SetAccount(writer))
	args.Source = historySource
	args.Classes = writer.FinalityClasses()
	args.Activation = func(uint32, uint64) error { return nil }
	chain, err := blockchain.NewBlockChain(&mock.AppStatusHandlerStub{})
	require.NoError(t, err)
	args.HolderPriorChain, args.HolderPriorFlags = chain, flags
	// The same actual qualContainmentArgs native trie depth used by the F2
	// authenticated previous-root reader, not a selected runtime value.
	args.RecipientProofTrieDepth = 5
	n.imp, err = NewFinalityImport(args)
	require.NoError(t, err)
	require.NoError(t, a.BindLocalFinalityAndNativeHolderPolicy(n.imp, writer, 0, 0))
	open := func(h data.HeaderHandler) *HeaderTimeContext {
		t.Helper()
		root, e := n.store.RootHash()
		require.NoError(t, e)
		require.Zero(t, n.store.JournalLen())
		history.predecessor, history.root = bytes.Clone(n.tipHash), bytes.Clone(root)
		chain.SetLastExecutionInfo(n.tip, &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
			HeaderHash: n.tipHash, HeaderNonce: n.tip.GetNonce(), HeaderRound: n.tip.GetRound(), HeaderEpoch: n.tip.GetEpoch(), RootHash: root,
		}})
		require.NoError(t, h.SetTimeStamp(20))
		require.NoError(t, n.begin(h))
		ctx, e := clock.Begin(h)
		require.NoError(t, e)
		return ctx
	}
	stage := func(req HolderDecisionRequest, charge func(uint64) error) error {
		return n.imp.records.boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
			return writer.StageOwnedNativeDecision(op, req.Class, req.Holder, req.Body, req.Certificate, charge)
		})
	}
	codec, err := newHolderRecordCodec(a.codec, holderSyntheticFieldBytes)
	require.NoError(t, err)
	req := w.request(1)
	req.Class = class
	req.Body = f2ProfileDecisionBody(t, codec, req, 0, true)
	pk, err := codec.profileKey(req.Holder)
	require.NoError(t, err)
	dk, err := HolderDecisionKey(req.Class, req.Token, req.Holder)
	require.NoError(t, err)
	secondReq := w.request(1)
	secondReq.Class, secondReq.Holder = class, second
	secondReq.Body = f2ProfileDecisionBody(t, codec, secondReq, 0, true)
	secondPK, err := codec.profileKey(second)
	require.NoError(t, err)
	secondDK, err := HolderDecisionKey(class, req.Token, second)
	require.NoError(t, err)
	pbody, err := codec.profileBody(0)
	require.NoError(t, err)
	origin := n.next(false)
	ctx := open(origin)
	originHash, _ := ctx.HeaderIdentity()
	profileOwner := writer.profile.owner().(*holderNativeClassOwner)
	// The normal constructors can create an unpublished closed reader
	// with a wrong, but well-formed native hash configuration. Its holder
	// codec must refuse before attempting any independent history read.
	wrongHashArgs := a.args
	wrongHashArgs.Hasher = sha256.NewSha256()
	wrongHashAdmission, e := NewHolderDecisionAdmission(wrongHashArgs)
	require.NoError(t, e)
	wrongHashWriter, e := NewHolderNativeWriter(wrongHashAdmission)
	require.NoError(t, e)
	require.NoError(t, wrongHashWriter.BindNativeRecordOwners(nil, nil, nil))
	wrongHashProfile := wrongHashWriter.profile.owner().(*holderNativeClassOwner)
	require.ErrorIs(t, wrongHashProfile.VerifyHolderProfileFirst(ctx, req.Holder), ErrHolderDecisionAdmission)
	_, e = wrongHashProfile.CurrentHolderFinalProfile(ctx, req.Holder)
	require.ErrorIs(t, e, ErrHolderDecisionAdmission)
	// Even a second normal instance of the same labelled source cannot
	// stand in for the original importer's exact history owner.
	alternate := *profileOwner
	alternate.inventory = &f1NativeHolderHistorySourceFixture{f1NativeHolderHistoryFixture: history, sp222Source: n.src}
	_, err = alternate.importer()
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	require.ErrorIs(t, alternate.VerifyHolderProfileFirst(ctx, req.Holder), ErrHolderDecisionAdmission)
	// Actual prior absence cannot act as accepted first-ever inventory.
	before, journal := qualSP224State(t, n.store)
	// The registered promotion entry rejects incomplete logical keys and
	// unavailable record data through the same native class. It must not
	// advance the canonical source or alter the journal.
	for _, v := range []struct {
		key     []byte
		body    []byte
		version uint64
	}{
		{nil, pbody, 1}, {pk, nil, 1}, {pk, pbody, 2},
		{[]byte(holderProfileKeyPrefix), pbody, 1},
	} {
		require.Error(t, writer.profile.VerifyPromotion(v.key, v.version, nil, v.body))
	}
	require.Error(t, writer.decision.VerifyPromotion(nil, 1, nil, req.Body))
	require.Error(t, writer.decision.VerifyPromotion(dk, 1, nil, nil))
	require.Zero(t, history.verifiedPromotions)
	// The installed class is never a fallback for a missing owner or
	// malformed ordinary read input. These are refused before any charge.
	require.ErrorIs(t, (*HolderNativeWriter)(nil).BindNativeRecordOwners(nil, nil, nil), ErrHolderDecisionAdmission)
	var absentClass *holderNativeClassOwner
	require.Zero(t, absentClass.FinalizationGas(1, 0))
	require.ErrorIs(t, absentClass.Admit(nil, 0, nil, nil), ErrHolderDecisionAdmission)
	require.ErrorIs(t, absentClass.VerifyHolderProfileFirst(ctx, req.Holder), ErrHolderDecisionAdmission)
	_, err = absentClass.CurrentHolderFinalProfile(ctx, req.Holder)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	_, err = absentClass.CurrentHolderFinalState(ctx, HolderDecisionView{})
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	require.ErrorIs(t, profileOwner.VerifyHolderProfileFirst(ctx, nil), ErrHolderDecisionAdmission)
	_, err = profileOwner.CurrentHolderFinalProfile(ctx, nil)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	_, err = profileOwner.CurrentHolderFinalState(ctx, HolderDecisionView{})
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	require.ErrorIs(t, (*HolderNativeWriter)(nil).VerifyHolderDecisionAccount(HolderDecisionView{}, nil), ErrHolderDecisionAdmission)
	require.ErrorIs(t, writer.VerifyHolderDecisionAccount(HolderDecisionView{}, nil), ErrHolderDecisionAdmission)
	require.ErrorIs(t, writer.VerifyHolderDecisionAccount(HolderDecisionView{Class: class, Holder: req.Holder, Token: req.Token, CEBEpoch: req.CEBEpoch, Version: 1}, nil), ErrHolderDecisionAdmission)
	_, err = writer.StageOwnedNativeDecision(nil, class, req.Holder, req.Body, req.Certificate, nil)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	require.ErrorIs(t, profileOwner.VerifyPromotion(pk, 1, nil, pbody), ErrHolderDecisionAdmission)
	require.ErrorIs(t, writer.profile.VerifyPromotion(pk, 0, nil, pbody), ErrHolderDecisionAdmission)
	require.ErrorIs(t, writer.decision.VerifyPromotion([]byte(HolderDecisionKeyPrefix), 1, nil, req.Body), ErrHolderDecisionAdmission)
	require.ErrorIs(t, writer.profile.admitOwnedHolder(nil, 0, nil, nil), ErrHolderDecisionAdmission)
	require.ErrorIs(t, profileOwner.VerifyHolderProfileFirst(ctx, req.Holder), ErrHolderDecisionAdmission)
	require.ErrorIs(t, stage(req, func(uint64) error { t.Fatal("unavailable inventory charged"); return nil }), ErrHolderDecisionAdmission)
	for _, unavailable := range []HolderDecisionRequest{
		{Class: class, Holder: req.Holder},
		{Class: class, Holder: nil, Body: req.Body, Certificate: req.Certificate},
		{Class: class, Holder: req.Holder, Body: bytes.Repeat([]byte{0}, holderSyntheticRecordBytes+1)},
	} {
		require.ErrorIs(t, stage(unavailable, func(uint64) error { t.Fatal("unavailable input charged"); return nil }), ErrHolderDecisionAdmission)
	}

	// Interrupt the actual opened history trie, without changing the
	// independent inventory premise or any account. First-record readback
	// must refuse while the local storage service is unavailable.
	priorAccounts := n.imp.holderPrior.codec.state.accounts
	n.imp.holderPrior.codec.state.accounts = &f2PriorReadFault{AccountsAdapter: priorAccounts, at: "main unavailable"}
	require.ErrorIs(t, profileOwner.VerifyHolderProfileFirst(ctx, req.Holder), errF2PriorUnavailable)
	n.imp.holderPrior.codec.state.accounts = priorAccounts
	afterRead, journalRead := qualSP224State(t, n.store)
	require.Equal(t, before, afterRead)
	require.Equal(t, journal, journalRead)

	// The current retained-record reader cannot promote the actual
	// independent local observation of an absent record to retained data.
	absent, err := n.imp.readPriorHolderFinal(ctx, pk)
	require.NoError(t, err)
	require.Empty(t, absent.encoded)
	_, err = profileOwner.retained(ctx, pk, absent)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)

	// First-record local observation is not a history proof. Exercise
	// ordinary owner/serializer/activation unavailability at the original
	// selected-parent reader; none substitutes for retained inventory.
	_, err = profileOwner.firstPrior(nil, ctx, pk)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	_, err = profileOwner.firstPrior(n.imp, ctx, bytes.Repeat([]byte{'x'}, n.imp.holderPrior.codec.maxBytes))
	require.Error(t, err)
	priorActivation := n.imp.holderPrior.activation
	activationReads := 0
	n.imp.holderPrior.activation = func(epoch uint32, round uint64) error {
		activationReads++
		if activationReads == 2 {
			return errF2PriorUnavailable
		}
		return priorActivation(epoch, round)
	}
	_, err = profileOwner.firstPrior(n.imp, ctx, pk)
	n.imp.holderPrior.activation = priorActivation
	require.ErrorIs(t, err, errF2PriorUnavailable)
	require.Equal(t, 2, activationReads)
	localRoot, localJournal := qualSP224State(t, n.store)
	require.Equal(t, before, localRoot)
	require.Equal(t, journal, localJournal)

	history.first[string(pk)], history.first[string(dk)] = true, true
	history.first[string(secondPK)], history.first[string(secondDK)] = true, true
	// The real authority participant refuses without actual native policy,
	// evidence and an admitted nonce source even for the normal fixture.
	require.ErrorIs(t, writer.VerifyHolderDecisionAuthority(HolderDecisionView{
		Class: req.Class, Token: req.Token, Holder: req.Holder, Key: dk,
		CEBEpoch: req.CEBEpoch, Version: req.Version,
	}, req.Body, req.Certificate), ErrHolderDecisionAdmission)
	require.Zero(t, domainReads) // no native current binding installed in the labelled component specimen
	require.NoError(t, profileOwner.VerifyHolderProfileFirst(ctx, req.Holder))
	// The second independent local observation must still be available
	// after the existing labelled inventory callback.
	activationReads = 0
	n.imp.holderPrior.activation = func(epoch uint32, round uint64) error {
		activationReads++
		if activationReads == 3 {
			return errF2PriorUnavailable
		}
		return priorActivation(epoch, round)
	}
	err = profileOwner.VerifyHolderProfileFirst(ctx, req.Holder)
	n.imp.holderPrior.activation = priorActivation
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	require.Equal(t, 3, activationReads)
	// Unavailable serializer calls at the real native record-entry
	// boundary must always leave the original store untouched.
	nativeSerializer := a.codec.marshaller
	counter := &f2CovMarshalFault{Marshalizer: nativeSerializer, err: errF2PriorUnavailable}
	a.codec.marshaller = counter
	require.NoError(t, profileOwner.VerifyHolderProfileFirst(ctx, req.Holder))
	a.codec.marshaller = nativeSerializer
	require.Positive(t, counter.calls)
	require.Less(t, counter.calls, 128)
	// Exact-wire profile key encoding maps serializer unavailability to the
	// registration-record sentinel; the two physical locators propagate it.
	firstProfileErrors := []error{errInvalidRegistrationRecord, errF2PriorUnavailable, errF2PriorUnavailable}
	require.Len(t, firstProfileErrors, counter.calls)
	for at, expected := range firstProfileErrors {
		root, journal := qualSP224State(t, n.store)
		unavailable := &f2CovMarshalFault{Marshalizer: nativeSerializer, failAt: at + 1, err: errF2PriorUnavailable}
		a.codec.marshaller = unavailable
		e := profileOwner.VerifyHolderProfileFirst(ctx, req.Holder)
		a.codec.marshaller = nativeSerializer
		require.ErrorIs(t, e, expected, "first profile marshal %d", at+1)
		after, afterJournal := qualSP224State(t, n.store)
		require.Equal(t, root, after)
		require.Equal(t, journal, afterJournal)
		require.GreaterOrEqual(t, unavailable.calls, at+1)
	}
	// Current native final and pending reads must still be available
	// after the existing labelled first-inventory observation.
	for _, kind := range []string{"final", "pending"} {
		physical, e := n.imp.records.key(kind, pk)
		require.NoError(t, e)
		root, journal := qualSP224State(t, n.store)
		original := n.store.AccountsAdapter
		fault := &f2HolderReadFault{AccountsAdapter: original, key: physical, remaining: 1, err: errF2PriorUnavailable}
		n.store.AccountsAdapter = fault
		e = profileOwner.VerifyHolderProfileFirst(ctx, req.Holder)
		n.store.AccountsAdapter = original
		require.ErrorIs(t, e, errF2PriorUnavailable)
		after, afterJournal := qualSP224State(t, n.store)
		require.Equal(t, root, after)
		require.Equal(t, journal, afterJournal)
		require.Zero(t, fault.remaining)
	}
	afterFault, journalFault := qualSP224State(t, n.store)
	require.Equal(t, before, afterFault)
	require.Equal(t, journal, journalFault)
	// Read-only local account verification refuses unavailable serialization
	// and ordinary successor requests when no final profile exists.
	firstView := HolderDecisionView{Class: req.Class, Token: req.Token, Holder: req.Holder,
		Key: dk, CEBEpoch: req.CEBEpoch, Version: req.Version}
	counter = &f2CovMarshalFault{Marshalizer: nativeSerializer, err: errF2PriorUnavailable}
	a.codec.marshaller = counter
	require.NoError(t, writer.VerifyHolderDecisionAccount(firstView, req.Body))
	a.codec.marshaller = nativeSerializer
	require.Positive(t, counter.calls)
	require.Less(t, counter.calls, 128)
	firstAccountErrors := []error{
		ErrHolderDecisionAdmission, errInvalidRegistrationRecord, errF2PriorUnavailable,
		errInvalidRegistrationRecord, errF2PriorUnavailable, errF2PriorUnavailable, errF2PriorUnavailable,
	}
	require.Len(t, firstAccountErrors, counter.calls)
	for at, expected := range firstAccountErrors {
		root, journal := qualSP224State(t, n.store)
		unavailable := &f2CovMarshalFault{Marshalizer: nativeSerializer, failAt: at + 1, err: errF2PriorUnavailable}
		a.codec.marshaller = unavailable
		e := writer.VerifyHolderDecisionAccount(firstView, req.Body)
		a.codec.marshaller = nativeSerializer
		require.ErrorIs(t, e, expected, "first account marshal %d", at+1)
		after, afterJournal := qualSP224State(t, n.store)
		require.Equal(t, root, after)
		require.Equal(t, journal, afterJournal)
		require.GreaterOrEqual(t, unavailable.calls, at+1)
	}
	missingProfileRequest := req
	missingProfileRequest.Version = 2
	successorWithoutProfile := firstView
	successorWithoutProfile.Version = 2
	require.ErrorIs(t, writer.VerifyHolderDecisionAccount(successorWithoutProfile,
		f2ProfileDecisionBody(t, codec, missingProfileRequest, 0, true)), ErrHolderDecisionAdmission)
	correctRoot, correctJournal := qualSP224State(t, n.store)
	require.Equal(t, before, correctRoot)
	require.Equal(t, journal, correctJournal)
	resources.unavailable = true
	view, err := a.Admit(req)
	require.NoError(t, err) // existing unit admission premise, not live authority
	// Use the fixture's real writer and resolved view. Ordinary structural
	// refusal must remain read-only before any resource reservation.
	for _, specimen := range []struct {
		name   string
		view   HolderDecisionView
		origin []byte
	}{
		{"wrong origin", view, nil},
		{"unavailable holder", func() HolderDecisionView { v := view.clone(); v.Holder = nil; return v }(), originHash},
		{"unavailable key", func() HolderDecisionView { v := view.clone(); v.Key = nil; return v }(), originHash},
		{"not first version", func() HolderDecisionView { v := view.clone(); v.Version++; return v }(), originHash},
	} {
		t.Run(specimen.name, func(t *testing.T) {
			root, journal := qualSP224State(t, n.store)
			require.Error(t, writer.decision.VerifyHolderProfileComposition(writer.profile, specimen.view, specimen.origin,
				nil, nil, req.Body, req.Certificate))
			after, afterJournal := qualSP224State(t, n.store)
			require.Equal(t, root, after)
			require.Equal(t, journal, afterJournal)
		})
	}
	reserveRoot, reserveJournal := qualSP224State(t, n.store)
	require.ErrorIs(t, writer.decision.VerifyHolderProfileComposition(writer.profile, view, originHash,
		nil, nil, req.Body, req.Certificate), ErrHolderDecisionAdmission)
	reserveAfter, reserveAt := qualSP224State(t, n.store)
	require.Equal(t, reserveRoot, reserveAfter)
	require.Equal(t, reserveJournal, reserveAt)
	// Exercise availability failures in the real composition's own
	// serialization, not a replacement profile or certificate owner.
	for _, specimen := range []struct {
		codec  *registrationRecords
		errors []error
	}{
		{a.codec, []error{
			errInvalidRegistrationRecord, errF2PriorUnavailable, errF2PriorUnavailable,
			errInvalidRegistrationRecord, errF2PriorUnavailable, errF2PriorUnavailable,
		}},
		{n.imp.records.codec, []error{
			errF2PriorUnavailable, errF2PriorUnavailable, ErrFinalityImport,
		}},
	} {
		recordCodec := specimen.codec
		serializer := recordCodec.marshaller
		counter := &f2CovMarshalFault{Marshalizer: serializer, err: errF2PriorUnavailable}
		recordCodec.marshaller = counter
		e := writer.decision.VerifyHolderProfileComposition(writer.profile, view, originHash, nil, nil, req.Body, req.Certificate)
		recordCodec.marshaller = serializer
		require.ErrorIs(t, e, ErrHolderDecisionAdmission)
		require.Positive(t, counter.calls)
		require.Less(t, counter.calls, 128)
		require.Len(t, specimen.errors, counter.calls)
		for at, expected := range specimen.errors {
			root, journal := qualSP224State(t, n.store)
			fault := &f2CovMarshalFault{Marshalizer: serializer, failAt: at + 1, err: errF2PriorUnavailable}
			recordCodec.marshaller = fault
			e := writer.decision.VerifyHolderProfileComposition(writer.profile, view, originHash, nil, nil, req.Body, req.Certificate)
			recordCodec.marshaller = serializer
			require.ErrorIs(t, e, expected, "composition marshal %d", at+1)
			after, afterJournal := qualSP224State(t, n.store)
			require.Equal(t, root, after)
			require.Equal(t, journal, afterJournal)
			require.GreaterOrEqual(t, fault.calls, at+1)
		}
	}
	require.ErrorIs(t, stage(req, func(uint64) error { t.Fatal("unavailable reserve charged"); return nil }), ErrHolderDecisionAdmission)
	resources.unavailable = false
	// The actual component quote owner refuses zero or overflowing total
	// resource bounds before reserve or charge; no new tariff is selected.
	oldGas := resources.gas
	for _, gas := range []uint64{0, ^uint64(0)} {
		resources.gas = gas
		root, journal := qualSP224State(t, n.store)
		calls := resources.calls
		require.ErrorIs(t, writer.decision.VerifyHolderProfileComposition(writer.profile, view, originHash,
			nil, nil, req.Body, req.Certificate), ErrHolderDecisionAdmission)
		require.Equal(t, calls, resources.calls)
		after, afterJournal := qualSP224State(t, n.store)
		require.Equal(t, root, after)
		require.Equal(t, journal, afterJournal)
	}
	resources.gas = oldGas
	// The current resource schedule ceases to agree with the independently
	// reserved quote before the first native charge. The original operation
	// must refuse without leaving either candidate or charging the payer.
	resources.changeAfterQuote = true
	require.ErrorIs(t, stage(req, func(uint64) error { t.Fatal("unreconciled tariff charged"); return nil }), ErrHolderDecisionAdmission)
	require.Len(t, resources.quoted, 1)
	resources.changeAfterQuote, resources.changed = false, false
	after, journalAfter := qualSP224State(t, n.store)
	require.Equal(t, before, after)
	require.Equal(t, journal, journalAfter)
	for _, p := range []pendingFinalCandidate{
		{key: pk, version: 1, body: pbody, origin: originHash},
		{key: dk, version: 1, body: req.Body, origin: originHash},
		{key: secondPK, version: 1, body: pbody, origin: originHash},
		{key: secondDK, version: 1, body: secondReq.Body, origin: originHash},
	} {
		history.promotions[string(p.key)] = p
		encoded, e := n.imp.records.encode(p)
		require.NoError(t, e)
		history.retained[string(p.key)] = holderCanonicalHead{version: binary.BigEndian.AppendUint64(nil, p.version), commitment: args.Hasher.Compute(string(encoded)), origin: bytes.Clone(originHash)}
	}
	// Owner181 #27: record the actual native class live-store work of
	// these labelled normal specimens using the existing carrier meter.
	// This excludes detached trie and certificate work, actual original
	// native route funding, and independently missing current authority;
	// it is not a full tariff, fee selection, or accepted native admission.
	measureClass := func(label string, run func() error) {
		t.Helper()
		meter, off := sp238Metered(n.store)
		defer off()
		work := meter.measure(t, run)
		require.Positive(t, work.Reads)
		require.Positive(t, work.Writes)
		t.Logf("F1_HOLDER_CLASS_LIVE_STORE class=%s shard=%d stage=%s work=%+v", class, shard, label, work)
	}
	encodedLength := func(candidate pendingFinalCandidate) int {
		t.Helper()
		raw, err := n.imp.records.encode(candidate)
		require.NoError(t, err)
		return len(raw)
	}
	charges := 0
	charge := func(gas uint64) error { require.Equal(t, n.class.gas, gas); charges++; return nil }
	measureClass("first-pair", func() error { return stage(req, charge) })
	require.Equal(t, 2, charges)
	// The original fixture's already-staged workset is pending, not
	// independent first-record absence. Readback refuses without a write.
	pendingRoot, pendingJournal := qualSP224State(t, n.store)
	require.ErrorIs(t, profileOwner.VerifyHolderProfileFirst(ctx, req.Holder), ErrHolderDecisionAdmission)
	pendingAfter, pendingAt := qualSP224State(t, n.store)
	require.Equal(t, pendingRoot, pendingAfter)
	require.Equal(t, pendingJournal, pendingAt)
	require.Len(t, resources.quoted, 2)
	require.Equal(t, []uint64{n.class.gas, n.class.gas}, resources.quoted[1].costs)
	require.Equal(t, uint64(2)*n.class.gas, resources.quoted[1].total)
	require.Zero(t, resources.quoted[1].registered)
	require.Equal(t, []int{encodedLength(history.promotions[string(pk)]), encodedLength(history.promotions[string(dk)])},
		resources.quoted[1].lengths)
	t.Logf("C6_HOLDER_FINALIZATION_FIXTURE class=%s stage=first-pair lengths=%v registered=%d costs=%v total=%d",
		class, resources.quoted[1].lengths, resources.quoted[1].registered, resources.quoted[1].costs, resources.quoted[1].total)
	// The same original block workset accounts for the first holder when
	// the second legitimate original reserves its own ordered pair.
	measureClass("second-pair", func() error { return stage(secondReq, charge) })
	require.Equal(t, 4, charges)
	require.Len(t, resources.quoted, 3)
	require.Equal(t, []uint64{n.class.gas, n.class.gas}, resources.quoted[2].costs)
	require.Equal(t, uint64(2)*n.class.gas, resources.quoted[2].total)
	require.Equal(t, 2, resources.quoted[2].registered)
	require.Equal(t, []int{encodedLength(history.promotions[string(secondPK)]), encodedLength(history.promotions[string(secondDK)])},
		resources.quoted[2].lengths)
	t.Logf("C6_HOLDER_FINALIZATION_FIXTURE class=%s stage=second-pair lengths=%v registered=%d costs=%v total=%d",
		class, resources.quoted[2].lengths, resources.quoted[2].registered, resources.quoted[2].costs, resources.quoted[2].total)
	manifest, err := n.imp.records.originItems(originHash)
	require.NoError(t, err)
	require.Equal(t, [][]byte{
		history.retained[string(pk)].commitment, history.retained[string(dk)].commitment,
		history.retained[string(secondPK)].commitment, history.retained[string(secondDK)].commitment,
	}, manifest)
	_, err = writer.profile.CurrentHolderFinalProfile(ctx, req.Holder)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission) // pending is not current
	clock.End(ctx)
	require.Error(t, writer.VerifyHolderDecisionAccount(firstView, req.Body), "closed header lease is unavailable")
	n.commit(origin)
	carry := n.run(n.next(true))
	m := n.meta([]data.HeaderHandler{carry}, []data.HeaderHandler{origin})
	n.run(n.next(false, m))
	n.run(n.next(false, n.meta(nil, nil)))
	promoting := n.next(false, n.meta(nil, nil))
	measureClass("canonical-four", func() error { ctx = open(promoting); return nil })
	// The immutable selected predecessor still contains the legitimate
	// pending pair; neither it nor the subsequent in-block promotion can
	// satisfy a fresh first-record nonmembership proof.
	_, err = profileOwner.firstPrior(n.imp, ctx, pk)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	_, err = writer.decision.owner().(*holderNativeClassOwner).firstPrior(n.imp, ctx, dk)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	// The real F3 import produces both current-block canonical observations.
	currentProfile, err := writer.profile.CurrentHolderFinalProfile(ctx, req.Holder)
	require.NoError(t, err)
	require.Equal(t, history.retained[string(pk)].commitment, currentProfile.commitment)
	require.Equal(t, history.retained[string(pk)].origin, currentProfile.origin)
	secondProfile, err := writer.profile.CurrentHolderFinalProfile(ctx, second)
	require.NoError(t, err)
	require.Equal(t, history.retained[string(secondPK)].commitment, secondProfile.commitment)
	require.Equal(t, history.retained[string(secondPK)].origin, secondProfile.origin)
	require.Equal(t, 4, history.verifiedPromotions)
	// The actual decision class now has genuine fixture canonical mechanics,
	// but no independently admitted current/original certificate authority.
	// A normal body and native final envelope must still not supply residue.
	cebHash, dependencyHash, err := a.args.Dependencies.VerifyCurrentEpoch(req.Token, req.CEBEpoch)
	require.NoError(t, err)
	_, err = writer.decision.CurrentHolderFinalState(ctx, HolderDecisionView{
		Class: req.Class, Token: req.Token, Holder: req.Holder, Key: dk,
		CEBEpoch: req.CEBEpoch, Version: 1, CEBHash: cebHash, DependencyHash: dependencyHash,
	})
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	// The real current decision read still rejects mismatched request
	// identity or dependency commitments even though the final pair exists.
	currentView := HolderDecisionView{Class: req.Class, Token: req.Token, Holder: req.Holder,
		Key: dk, CEBEpoch: req.CEBEpoch, Version: 1, CEBHash: cebHash, DependencyHash: dependencyHash}
	root, at := qualSP224State(t, n.store)
	for _, change := range []func(*HolderDecisionView){
		func(v *HolderDecisionView) { v.Key = nil },
		func(v *HolderDecisionView) { v.CEBEpoch++ },
		func(v *HolderDecisionView) { v.CEBHash = nil },
		func(v *HolderDecisionView) { v.DependencyHash = nil },
	} {
		v := currentView.clone()
		change(&v)
		read, e := writer.decision.CurrentHolderFinalState(ctx, v)
		require.ErrorIs(t, e, ErrHolderDecisionAdmission)
		require.Zero(t, read.version)
		require.Empty(t, read.commitment)
	}
	// The original importer really retains the pair, not an arbitrary
	// supplied raw profile. Check that absent or inconsistent caller-side
	// final bodies cannot advance the successor composition.
	profileFinal, _, err := a.heads.final(pk)
	require.NoError(t, err)
	decisionFinal, _, err := a.heads.final(dk)
	require.NoError(t, err)
	require.NotEmpty(t, profileFinal)
	require.NotEmpty(t, decisionFinal)
	currentOrigin, _ := ctx.HeaderIdentity()
	for _, specimen := range []struct{ profile, decision []byte }{
		{[]byte("labelled wrong profile"), decisionFinal},
		{profileFinal, []byte("labelled wrong decision")},
		{profileFinal, decisionFinal}, // old version is not the successor
	} {
		require.ErrorIs(t, writer.decision.VerifyHolderProfileComposition(writer.profile, currentView,
			currentOrigin, specimen.profile, specimen.decision, req.Body, req.Certificate), ErrHolderDecisionAdmission)
	}
	unchanged, unchangedAt := qualSP224State(t, n.store)
	require.Equal(t, root, unchanged)
	require.Equal(t, at, unchangedAt)
	clock.End(ctx)
	n.commit(promoting)
	// A completed block's promotion observations are not a live read source.
	_, _, err = n.imp.holderPrior.currentPromotion(ctx, pk)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	_, _, err = n.imp.holderPrior.currentPromotion(nil, pk)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	// Independent retained current facts remain required at the next parent.
	successor := n.next(false)
	ctx = open(successor)
	req.Version, req.Predecessor = 2, bytes.Clone(history.retained[string(dk)].commitment)
	req.Body = f2ProfileDecisionBody(t, codec, req, 0, true)
	// Preserve the actual persisted profile and independent retained
	// component premise. Only the native final-slot read is unavailable.
	readRoot, readJournal := qualSP224State(t, n.store)
	physical, err := n.imp.records.key("final", pk)
	require.NoError(t, err)
	baseAccounts := n.store.AccountsAdapter
	failures := 0
	currentProfileReadErrors := []error{errF2PriorUnavailable, ErrHolderDecisionAdmission}
	for at := 1; at <= 16; at++ {
		root, journal := qualSP224State(t, n.store)
		fault := &f2HolderReadFault{AccountsAdapter: baseAccounts, key: physical, remaining: at, err: errF2PriorUnavailable}
		n.store.AccountsAdapter = fault
		_, readErr := writer.profile.CurrentHolderFinalProfile(ctx, req.Holder)
		n.store.AccountsAdapter = baseAccounts
		if fault.remaining > 0 {
			require.NoError(t, readErr)
			break
		}
		failures++
		require.LessOrEqual(t, at, len(currentProfileReadErrors))
		require.ErrorIs(t, readErr, currentProfileReadErrors[at-1], "current profile read %d", at)
		currentRoot, currentJournal := qualSP224State(t, n.store)
		require.Equal(t, root, currentRoot)
		require.Equal(t, journal, currentJournal)
		require.Equal(t, readRoot, currentRoot)
		require.Equal(t, readJournal, currentJournal)
	}
	require.Positive(t, failures)
	require.Less(t, failures, 16)
	require.Len(t, currentProfileReadErrors, failures)
	// Repeat the same storage-availability check through the actual
	// native writer account reader (read-only, no decision or certificate verification).
	accountView := HolderDecisionView{Class: req.Class, Token: req.Token,
		Holder: req.Holder, Key: dk, CEBEpoch: req.CEBEpoch, Version: req.Version,
		Predecessor: req.Predecessor}
	// A successor account check also reads the committed profile epoch.
	// Ordinary inconsistent control information is refused, without
	// admitting the successor or changing the retained data.
	require.ErrorIs(t, writer.VerifyHolderDecisionAccount(accountView,
		f2ProfileDecisionBody(t, codec, req, 1, true)), ErrHolderDecisionAdmission)
	currentSerializer := a.codec.marshaller
	serialReads := &f2CovMarshalFault{Marshalizer: currentSerializer, err: errF2PriorUnavailable}
	a.codec.marshaller = serialReads
	err = writer.VerifyHolderDecisionAccount(accountView, req.Body)
	a.codec.marshaller = currentSerializer
	require.NoError(t, err)
	require.Positive(t, serialReads.calls)
	require.Less(t, serialReads.calls, 128)
	// The native reader distinguishes exact-wire key/body failures, raw
	// FINAL-slot serializer failures and normalized lineage/envelope checks.
	currentAccountMarshalErrors := []error{
		ErrHolderDecisionAdmission, errInvalidRegistrationRecord,
		errF2PriorUnavailable, errF2PriorUnavailable, errF2PriorUnavailable,
		errInvalidRegistrationRecord,
		errF2PriorUnavailable, errF2PriorUnavailable, errF2PriorUnavailable,
		ErrHolderDecisionAdmission, ErrHolderDecisionAdmission, ErrHolderDecisionAdmission,
		ErrHolderDecisionAdmission, ErrHolderDecisionAdmission, ErrHolderDecisionAdmission,
		ErrHolderDecisionAdmission, ErrHolderDecisionAdmission, ErrHolderDecisionAdmission,
		ErrHolderDecisionAdmission,
		errF2PriorUnavailable, errF2PriorUnavailable, errF2PriorUnavailable,
	}
	require.Len(t, currentAccountMarshalErrors, serialReads.calls)
	for at, expected := range currentAccountMarshalErrors {
		root, journal := qualSP224State(t, n.store)
		fault := &f2CovMarshalFault{Marshalizer: currentSerializer, failAt: at + 1, err: errF2PriorUnavailable}
		a.codec.marshaller = fault
		e := writer.VerifyHolderDecisionAccount(accountView, req.Body)
		a.codec.marshaller = currentSerializer
		require.ErrorIs(t, e, expected, "current account marshal %d", at+1)
		after, afterJournal := qualSP224State(t, n.store)
		require.Equal(t, root, after)
		require.Equal(t, journal, afterJournal)
		require.GreaterOrEqual(t, fault.calls, at+1)
	}
	accountFailures := 0
	currentAccountReadErrors := []error{errF2PriorUnavailable, errF2PriorUnavailable, ErrHolderDecisionAdmission, errF2PriorUnavailable}
	for at := 1; at <= 16; at++ {
		root, journal := qualSP224State(t, n.store)
		fault := &f2HolderReadFault{AccountsAdapter: baseAccounts, key: physical, remaining: at, err: errF2PriorUnavailable}
		n.store.AccountsAdapter = fault
		readErr := writer.VerifyHolderDecisionAccount(accountView, req.Body)
		n.store.AccountsAdapter = baseAccounts
		if fault.remaining > 0 {
			require.NoError(t, readErr)
			break
		}
		accountFailures++
		require.LessOrEqual(t, at, len(currentAccountReadErrors))
		require.ErrorIs(t, readErr, currentAccountReadErrors[at-1], "current account read %d", at)
		currentRoot, currentJournal := qualSP224State(t, n.store)
		require.Equal(t, root, currentRoot)
		require.Equal(t, journal, currentJournal)
		require.Equal(t, readRoot, currentRoot)
		require.Equal(t, readJournal, currentJournal)
	}
	require.Positive(t, accountFailures)
	require.Less(t, accountFailures, 16)
	require.Len(t, currentAccountReadErrors, accountFailures)
	retained := history.retained[string(pk)]
	delete(history.retained, string(pk))
	require.ErrorIs(t, stage(req, func(uint64) error { t.Fatal("unavailable current history charged"); return nil }), ErrHolderDecisionAdmission)
	history.retained[string(pk)] = retained
	measureClass("successor", func() error { return stage(req, charge) })
	require.Equal(t, 5, charges)
	require.Len(t, resources.quoted, 4)
	require.Equal(t, []uint64{n.class.gas}, resources.quoted[3].costs)
	require.Equal(t, n.class.gas, resources.quoted[3].total)
	require.Zero(t, resources.quoted[3].registered)
	successorOrigin, _ := ctx.HeaderIdentity()
	require.Equal(t, []int{encodedLength(pendingFinalCandidate{key: dk, version: req.Version,
		predecessor: req.Predecessor, body: req.Body, origin: successorOrigin})}, resources.quoted[3].lengths)
	t.Logf("C6_HOLDER_FINALIZATION_FIXTURE class=%s stage=successor lengths=%v registered=%d costs=%v total=%d",
		class, resources.quoted[3].lengths, resources.quoted[3].registered, resources.quoted[3].costs, resources.quoted[3].total)
	// The labelled composition specimen above deliberately does not install an
	// actual P12 producer. Install the real F07 binding now and show that the
	// same writer refuses if its retained deployment identity becomes
	// unavailable. No second class domain supplier or accepted authority.
	require.NoError(t, a.BindNativeCurrentControl(w.setup))
	require.Equal(t, 1, domainReads)
	domainAvailable = false
	require.ErrorIs(t, writer.VerifyHolderDecisionAuthority(HolderDecisionView{
		Class: req.Class, Token: req.Token, Holder: req.Holder, Key: dk,
		CEBEpoch: req.CEBEpoch, Version: req.Version,
	}, req.Body, req.Certificate), ErrHolderDecisionAdmission)
	require.Equal(t, 2, domainReads)
	domainAvailable = true
	// The restored deployment identity still does not supply the separate
	// writer authority policy or selected C01 profile.
	before, journal = qualSP224State(t, n.store)
	require.ErrorIs(t, writer.VerifyHolderDecisionAuthority(HolderDecisionView{
		Class: req.Class, Token: req.Token, Holder: req.Holder, Key: dk,
		CEBEpoch: req.CEBEpoch, Version: req.Version,
	}, req.Body, req.Certificate), ErrHolderDecisionAdmission)
	require.Equal(t, 3, domainReads)
	decisionOwner := writer.decision.owner().(*holderNativeClassOwner)
	require.ErrorIs(t, decisionOwner.VerifyHolderProfileComposition(profileOwner, HolderDecisionView{}, nil, nil, nil, nil, nil), ErrHolderDecisionAdmission)
	_, err = a.readCurrentC01HolderPolicy(ctx, writer.decision, HolderAppliedPlaneBinding{}, nil, nil)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	after, journalAfter = qualSP224State(t, n.store)
	require.Equal(t, before, after)
	require.Equal(t, journal, journalAfter)
	clock.End(ctx)
	n.commit(successor)
}

// The actual policy participant obtains a detached view of the reviewed
// bounded authority DATA; working on its own observation cannot alter the
// native current authority material. No real appointment is asserted.
func TestQualF1NativeHolderPolicyBodyDetached(t *testing.T) {
	store := qualRegistrationStore(t, 0)
	codec := sp238Gate(t, store).codec
	bodies, err := newAuthorityBodyCodec(codec, authorityBodyBounds{4096, 2048, 64, 10})
	require.NoError(t, err)
	body, err := bodies.decode(qualB9Bytes(t, "A_body"))
	require.NoError(t, err)
	observed := holderWriterPolicyBody(body)
	require.True(t, bytes.Equal(body.raw, observed.raw))
	require.True(t, bytes.Equal(body.hash, observed.hash))
	require.Equal(t, len(body.members), len(observed.members))
	// Ordinary working buffers are independently owned.
	for i, fields := range [][][]byte{
		{body.raw, observed.raw}, {body.hash, observed.hash}, {body.id, observed.id},
		{body.version, observed.version}, {body.role, observed.role}, {body.owner, observed.owner},
		{body.programme, observed.programme}, {body.predecessorVersion, observed.predecessorVersion},
		{body.predecessorHash, observed.predecessorHash},
	} {
		require.True(t, bytes.Equal(fields[0], fields[1]), "field %d", i)
		if len(fields[0]) > 0 {
			require.False(t, &fields[0][0] == &fields[1][0], "field %d", i)
		}
	}
	for i, member := range body.members {
		require.True(t, bytes.Equal(member, observed.members[i]))
		require.False(t, &member[0] == &observed.members[i][0])
	}
}

// The existing independent normal KATs are inert bytes, never competent
// authority, a valid certificate submission or native retained association.
// This checks the private transient observation's exact binding and ownership.
func TestQualF1NativeHolderVerifiedAuthorityObservation(t *testing.T) {
	base, vectors := f2HolderVectors(t)
	native := sp238SCodec(t, qualRegistrationStore(t, 0))
	codec, err := newHolderRecordCodec(native, holderSyntheticFieldBytes)
	require.NoError(t, err)
	token, holder := f2HolderVectorHex(t, base["token"]), f2HolderVectorHex(t, base["wallet"])
	count := 0
	for _, v := range vectors {
		if v.Kind != "certificate_body" || v.Expected["refuse"] != nil {
			continue
		}
		var role string
		require.NoError(t, json.Unmarshal(v.Expected["role"], &role))
		class := HolderEligibilityDecision
		if role == scopedFCA {
			class = HolderFinancialCrimeDecision
		}
		ctx := f2HolderContext(base, v.Context)
		key, err := HolderDecisionKey(class, token, holder)
		require.NoError(t, err)
		body := f2HolderVectorHex(t, ctx["certified_body"])
		decision, err := codec.decision(class, body)
		require.NoError(t, err)
		prior := f2HolderVectorNumber(t, v.Expected["nonce"])
		var predecessor []byte
		if prior > 0 {
			predecessor = f2HolderVectorHex(t, ctx["prior_hash"])
		}
		view := HolderDecisionView{Class: class, Key: key, Token: token, Holder: holder, Version: decision.version,
			CEBEpoch: decision.identity.cebEpoch, CEBHash: f2HolderVectorHex(t, ctx["ceb_hash"]),
			DependencyHash: f2HolderVectorHex(t, ctx["dependency_hash"]), Predecessor: predecessor}
		origin := f2HolderVectorHex(t, ctx["origin"])
		// Only the existing preimage bytes are used for this detached
		// byte-commitment comparison, not passed to a native writer.
		preimage, err := hex.DecodeString(v.Hex)
		require.NoError(t, err)
		view.verifiedAuthority = &nativeHolderVerifiedAuthority{
			origin: origin, key: key, predecessor: predecessor, version: decision.version,
			nonce: binary.BigEndian.AppendUint64(nil, prior), requestDigest: f2HolderVectorHex(t, v.Expected["digest"]),
			certificateHash: native.hasher.Compute(string(preimage)),
			authority: NativeHolderOriginAuthority{Purpose: []byte(role), SetID: f2HolderVectorHex(t, ctx["set_id"]),
				Version: decision.authority, Hash: f2HolderVectorHex(t, ctx["set_hash"]), CEBHash: view.CEBHash, DependencyHash: view.DependencyHash},
		}
		copyView := view.clone()
		require.Equal(t, view.verifiedAuthority, copyView.verifiedAuthority)
		require.NotSame(t, view.verifiedAuthority, copyView.verifiedAuthority)
		for _, pair := range [][2][]byte{
			{view.verifiedAuthority.origin, copyView.verifiedAuthority.origin},
			{view.verifiedAuthority.key, copyView.verifiedAuthority.key},
			{view.verifiedAuthority.predecessor, copyView.verifiedAuthority.predecessor},
			{view.verifiedAuthority.nonce, copyView.verifiedAuthority.nonce},
			{view.verifiedAuthority.requestDigest, copyView.verifiedAuthority.requestDigest},
			{view.verifiedAuthority.certificateHash, copyView.verifiedAuthority.certificateHash},
			{view.verifiedAuthority.authority.Purpose, copyView.verifiedAuthority.authority.Purpose},
			{view.verifiedAuthority.authority.SetID, copyView.verifiedAuthority.authority.SetID},
			{view.verifiedAuthority.authority.Hash, copyView.verifiedAuthority.authority.Hash},
			{view.verifiedAuthority.authority.CEBHash, copyView.verifiedAuthority.authority.CEBHash},
			{view.verifiedAuthority.authority.DependencyHash, copyView.verifiedAuthority.authority.DependencyHash},
		} {
			if len(pair[0]) > 0 {
				require.NotSame(t, &pair[0][0], &pair[1][0])
			}
		}
		require.True(t, copyView.verifiedAuthority.matches(codec, copyView, origin, body, preimage))
		// Detached inert KAT data: independently corrupt the observed role,
		// body and input scope; none of these reads can reach a writer.
		wrongRole := copyView.clone()
		wrongRole.verifiedAuthority.authority.Purpose = []byte("other fixture purpose")
		require.False(t, wrongRole.verifiedAuthority.matches(codec, wrongRole, origin, body, preimage))
		require.False(t, copyView.verifiedAuthority.matches(codec, copyView, origin, []byte("malformed document"), preimage))
		wrongScope := copyView.clone()
		wrongScope.CEBEpoch++
		require.False(t, wrongScope.verifiedAuthority.matches(codec, wrongScope, origin, body, preimage))
		copyView.verifiedAuthority = nil
		require.False(t, copyView.verifiedAuthority.matches(codec, copyView, origin, body, preimage))
		count++
	}
	require.Equal(t, 6, count)
}

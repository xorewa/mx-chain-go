package drwa

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/mock"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever/blockchain"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// This fixture registers native finalization classes in the real import
// owner. Its proof and tariff are the existing SP2-22 unit premises, not
// actual holder authority, measured gas or a qualified canonical proof.
type f1HolderNativeClassFixture struct {
	*sp222Class
	proof           *f2ProfileCompositionFixture
	expectedProfile holderFinalProfileOwner
	// Labelled unit-only first/current canonical premises, keyed by holder.
	firstProfiles   map[string]bool
	currentProfiles map[string]holderFinalProfileState
}

func (c *f1HolderNativeClassFixture) CurrentHolderFinalState(*HeaderTimeContext, HolderDecisionView) (holderFinalReadState, error) {
	// This is a staging fixture, not an independently authenticated FINAL read.
	return holderFinalReadState{}, ErrHolderDecisionAdmission
}

func (c *f1HolderNativeClassFixture) CurrentHolderFinalProfile(_ *HeaderTimeContext, holder []byte) (holderFinalProfileState, error) {
	if expected, ok := c.currentProfiles[string(holder)]; ok {
		return expected, nil
	}
	return holderFinalProfileState{}, ErrHolderDecisionAdmission
}

func (c *f1HolderNativeClassFixture) VerifyHolderProfileFirst(_ *HeaderTimeContext, holder []byte) error {
	if !c.firstProfiles[string(holder)] {
		return ErrHolderDecisionAdmission
	}
	return nil
}

func (c *f1HolderNativeClassFixture) VerifyHolderProfileComposition(profile holderFinalProfileOwner, view HolderDecisionView, origin, profileFinal, decisionFinal, body, certificate []byte) error {
	if c.proof == nil || profile != c.expectedProfile {
		return ErrHolderDecisionAdmission
	}
	return c.proof.VerifyHolderProfileComposition(view, origin, profileFinal, decisionFinal, body, certificate)
}

func (c *f1HolderNativeClassFixture) VerifyPromotion(key []byte, version uint64, predecessor, body []byte) error {
	return c.Admit(key, version, predecessor, body)
}

func TestQualF1HolderNativeWriterRegistration(t *testing.T) {
	for _, kind := range []HolderDecisionClass{HolderEligibilityDecision, HolderFinancialCrimeDecision} {
		t.Run(string(kind), func(t *testing.T) {
			w := sp241SNew(t, "preserve-and-close", "OPEN")
			// Use the normal native account creation owner, never a raw marker.
			account, err := w.n.store.LoadAccount(w.holder)
			require.NoError(t, err)
			require.NoError(t, w.n.store.SaveAccount(account))
			w.commit()

			n := newSP222Node(t, w.n.shard, true)
			args := n.imp.args
			args.Accounts = w.n.store
			args.Marshaller, args.Hasher = w.a.args.Marshaller, w.a.args.Hasher
			profileClass := &f1HolderNativeClassFixture{sp222Class: &sp222Class{gas: n.class.gas}}
			proof := &f2ProfileCompositionFixture{}
			decisionClass := &f1HolderNativeClassFixture{sp222Class: &sp222Class{gas: n.class.gas}, proof: proof, expectedProfile: profileClass}
			args.Classes = map[string]FinalityRecordClass{
				holderProfileKeyPrefix: profileClass, HolderDecisionKeyPrefix: decisionClass,
				"class/": n.class,
			}
			args.Activation = func(uint32, uint64) error { return nil }
			importer, err := NewFinalityImport(args)
			require.NoError(t, err)
			require.NoError(t, w.a.BindLocalFinality(importer))
			// The original evaluated header is the same native fixture header
			// bound to the local admission source, not a request-supplied origin.
			header := qualT42Header(w.n.shard, 1)
			origin, _ := w.n.context.HeaderIdentity()
			require.NoError(t, importer.BeginBlock(header, origin))
			// Ordinary registered native records in this block remain part
			// of the same bounded import workset before and after the pair.
			other := func(key string) []byte {
				t.Helper()
				logical, body := []byte(key), []byte("native fixture record")
				require.NoError(t, importer.Stage(logical, 1, nil, body, func(uint64) error { return nil }))
				q, err := importer.records.key("pending", logical)
				require.NoError(t, err)
				raw, err := importer.records.read(q)
				require.NoError(t, err)
				require.NotEmpty(t, raw)
				return args.Hasher.Compute(string(raw))
			}
			before := other("class/fixture-prior")

			codec, err := newHolderRecordCodec(w.a.codec, holderSyntheticFieldBytes)
			require.NoError(t, err)
			req := w.request(1)
			req.Class = kind
			req.Body = f2ProfileDecisionBody(t, codec, req, 0, true)
			// Borrow the one native owner established at BeginBlock, before
			// the prior native item. Starting a separate owner over dirty
			// accounts is intentionally not permitted.
			owner := importer.records.boundary
			var charged []uint64
			require.NoError(t, owner.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
				return stageNativeHolderProfileDecision(op, w.a, importer, req, func(gas uint64) error {
					charged = append(charged, gas)
					return nil
				}, nil)
			}))
			require.Equal(t, 1, proof.proofCalls)
			require.Equal(t, []uint64{n.class.gas, n.class.gas}, charged)
			require.Equal(t, []int{1}, profileClass.positions)
			require.Equal(t, []int{2}, decisionClass.positions)

			pkey, err := codec.profileKey(req.Holder)
			require.NoError(t, err)
			dkey, err := HolderDecisionKey(kind, req.Token, req.Holder)
			require.NoError(t, err)
			ordered := [][]byte{before}
			for _, key := range [][]byte{pkey, dkey} {
				final, _, err := importer.Final(key)
				require.NoError(t, err)
				require.Empty(t, final, "pending is not gate-readable")
				q, err := importer.records.key("pending", key)
				require.NoError(t, err)
				raw, err := importer.records.read(q)
				require.NoError(t, err)
				require.NotEmpty(t, raw)
				ordered = append(ordered, args.Hasher.Compute(string(raw)))
			}
			ordered = append(ordered, other("class/fixture-subsequent"))
			items, err := importer.records.originItems(origin)
			require.NoError(t, err)
			require.Equal(t, ordered, items)
			require.Empty(t, w.n.value(pkey), "no raw authoritative marker")
			require.Nil(t, importer.charge)
			// Only the original native block commit persists all the prior,
			// ordered holder pair and subsequent records together.
			_, err = w.n.store.Commit()
			require.NoError(t, err)
			importer.EndBlock(true)
		})
	}
}

// Each case uses the same normal positive request and deliberately omits an
// owning dependency, like a node not yet ready for holder admission. No
// fabricated wire/proof material is supplied to the missing owner.
func TestQualF1HolderNativeWriterUnavailablePrerequisite(t *testing.T) {
	for _, missing := range []string{"importer", "admission", "activation", "profile-class", "decision-class",
		"promotion-owner", "proof", "generic-class", "canonical-unavailable", "funding-unavailable", "unbound-importer", "different-importer", "charge", "executing-block", "holder-account", "activation-unavailable", "header-source", "header-unavailable", "header-behind", "serialization-unavailable"} {
		t.Run(missing, func(t *testing.T) {
			w := sp241SNew(t, "preserve-and-close", "OPEN")
			if missing != "holder-account" {
				a, err := w.n.store.LoadAccount(w.holder)
				require.NoError(t, err)
				require.NoError(t, w.n.store.SaveAccount(a))
				w.commit()
			}
			n := newSP222Node(t, w.n.shard, true)
			args := n.imp.args
			args.Accounts = w.n.store
			args.Marshaller, args.Hasher = w.a.args.Marshaller, w.a.args.Hasher
			proof := &f2ProfileCompositionFixture{}
			class := &f1HolderNativeClassFixture{sp222Class: &sp222Class{gas: n.class.gas}, proof: proof}
			class.expectedProfile = class
			args.Classes = map[string]FinalityRecordClass{
				holderProfileKeyPrefix: class, HolderDecisionKeyPrefix: class,
			}
			args.Activation = func(uint32, uint64) error { return nil }
			switch missing {
			case "activation":
				args.Activation = nil
			case "activation-unavailable":
				args.Activation = func(uint32, uint64) error { return ErrHolderDecisionAdmission }
			case "profile-class":
				delete(args.Classes, holderProfileKeyPrefix)
			case "decision-class":
				delete(args.Classes, HolderDecisionKeyPrefix)
			case "generic-class":
				// A node with the broader DRWA namespace registered has
				// not yet installed the required exact decision class.
				delete(args.Classes, HolderDecisionKeyPrefix)
				args.Classes["DRWA@"] = n.class
			case "canonical-unavailable":
				proof.err = ErrHolderDecisionAdmission
			case "promotion-owner":
				args.Classes[HolderDecisionKeyPrefix] = n.class
			case "proof":
				// A normal FINAL read owner cannot substitute for this
				// class's unavailable write-side proof/resource owner.
				args.Classes[HolderDecisionKeyPrefix] = &f2FinalReadFixtureClass{sp222Class: sp222Class{gas: n.class.gas}}
			}
			importer, err := NewFinalityImport(args)
			require.NoError(t, err)
			if missing == "different-importer" {
				bound, err := NewFinalityImport(args)
				require.NoError(t, err)
				require.NoError(t, w.a.BindLocalFinality(bound))
			} else if missing != "unbound-importer" && missing != "activation" {
				require.NoError(t, w.a.BindLocalFinality(importer))
			}
			if missing != "executing-block" {
				origin, _ := w.n.context.HeaderIdentity()
				header := qualT42Header(w.n.shard, 1)
				if missing == "header-behind" {
					// The block processor moved to its next evaluated header;
					// the account hook has not received that header yet.
					header = qualT42Header(w.n.shard, 2)
					raw, err := args.Marshaller.Marshal(header)
					require.NoError(t, err)
					origin = args.Hasher.Compute(string(raw))
				}
				require.NoError(t, importer.BeginBlock(header, origin))
			}
			codec, err := newHolderRecordCodec(w.a.codec, holderSyntheticFieldBytes)
			require.NoError(t, err)
			req := w.request(1)
			req.Body = f2ProfileDecisionBody(t, codec, req, 0, true)
			chargeCount := 0
			charge := func(uint64) error {
				chargeCount++
				if missing == "funding-unavailable" && chargeCount == 2 {
					// Original fee owner refuses the second item's reserve.
					// Native account effects must roll back; fee disposition
					// remains the originating owner's contract.
					return ErrFinalityImport
				}
				return nil
			}
			admission := w.a
			switch missing {
			case "importer":
				importer = nil
			case "admission":
				admission = nil
			case "charge":
				charge = nil
			case "header-source":
				admission.source = nil
			case "header-unavailable":
				admission.source = &sp238HSwitched{err: ErrInactiveHeaderTime}
			case "serialization-unavailable":
				w.a.codec.marshaller = &f2ProfileMarshalFault{
					Marshalizer: w.a.codec.marshaller,
					occurrence:  1,
					match: func(b *batch.Batch) bool {
						return len(b.Data) == 1 && bytes.Equal(b.Data[0], req.Holder)
					},
				}
			}
			root, journal := bytes.Clone(w.n.root()), w.n.store.JournalLen()
			owner, err := NewRollbackContainment(w.n.store)
			require.NoError(t, err)
			if missing == "funding-unavailable" {
				owner = importer.records.boundary
			}
			err = owner.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
				return stageNativeHolderProfileDecision(op, admission, importer, req, charge, nil)
			})
			// Pin the existing refusal, including the independent execution,
			// clock, resource and serialization error suppliers.
			switch missing {
			case "funding-unavailable":
				require.ErrorIs(t, err, ErrFinalityImport)
			case "header-unavailable":
				require.ErrorIs(t, err, ErrInactiveHeaderTime)
			case "serialization-unavailable":
				require.ErrorIs(t, err, errInvalidRegistrationRecord)
			default:
				require.ErrorIs(t, err, ErrHolderDecisionAdmission)
			}
			require.Equal(t, root, w.n.root())
			require.Equal(t, journal, w.n.store.JournalLen())
			if missing == "funding-unavailable" {
				require.Equal(t, 2, chargeCount)
				require.Equal(t, 1, proof.proofCalls)
				origin, _ := w.n.context.HeaderIdentity()
				items, err := importer.records.originItems(origin)
				require.NoError(t, err)
				require.Empty(t, items)
			} else {
				require.Zero(t, chargeCount)
				if missing == "canonical-unavailable" {
					require.Equal(t, 1, proof.proofCalls)
				}
			}
		})
	}
}

// Fill a native block with valid registered items so that precisely one
// slot remains. The approved first profile/decision pair needs two. This
// is ordinary resource pressure in a normal native storage fixture, not
// a measured live writer tariff or a canonical authority receipt.
func TestQualF1HolderNativeWriterBoundedWorkset(t *testing.T) {
	w := sp241SNew(t, "preserve-and-close", "OPEN")
	account, err := w.n.store.LoadAccount(w.holder)
	require.NoError(t, err)
	require.NoError(t, w.n.store.SaveAccount(account))
	w.commit()

	n := newSP222Node(t, w.n.shard, true)
	args := n.imp.args
	args.Accounts = w.n.store
	args.Marshaller, args.Hasher = w.a.args.Marshaller, w.a.args.Hasher
	proof := &f2ProfileCompositionFixture{}
	class := &f1HolderNativeClassFixture{sp222Class: &sp222Class{gas: n.class.gas}, proof: proof}
	class.expectedProfile = class
	args.Classes = map[string]FinalityRecordClass{
		holderProfileKeyPrefix: class, HolderDecisionKeyPrefix: class, "class/": n.class,
	}
	args.Activation = func(uint32, uint64) error { return nil }
	importer, err := NewFinalityImport(args)
	require.NoError(t, err)
	require.NoError(t, w.a.BindLocalFinality(importer))
	origin, _ := w.n.context.HeaderIdentity()
	require.NoError(t, importer.BeginBlock(qualT42Header(w.n.shard, 1), origin))

	for i := 0; i < importer.maxItems-1; i++ {
		key := []byte(fmt.Sprintf("class/normal-item-%d", i))
		require.NoError(t, importer.Stage(key, 1, nil, []byte("native fixture record"), func(uint64) error { return nil }))
	}
	before, err := importer.records.originItems(origin)
	require.NoError(t, err)
	require.Len(t, before, importer.maxItems-1)
	root, journal := qualSP224State(t, w.n.store)
	codec, err := newHolderRecordCodec(w.a.codec, holderSyntheticFieldBytes)
	require.NoError(t, err)
	req := w.request(1)
	req.Body = f2ProfileDecisionBody(t, codec, req, 0, true)
	owner := importer.records.boundary
	charges := 0
	require.ErrorIs(t, owner.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		return stageNativeHolderProfileDecision(op, w.a, importer, req, func(uint64) error {
			charges++
			return nil
		}, nil)
	}), ErrFinalityImport)
	require.Zero(t, charges)
	require.Zero(t, proof.proofCalls)
	require.Empty(t, class.positions)
	after, err := importer.records.originItems(origin)
	require.NoError(t, err)
	require.Equal(t, before, after)
	afterRoot, afterJournal := qualSP224State(t, w.n.store)
	require.Equal(t, root, afterRoot)
	require.Equal(t, journal, afterJournal)
}

// A native importer may be instantiated before the protected storage owner
// exists. Absence of that account is an unavailable workset, not an empty
// admitted workset and not permission to consult a substitute proof.
func TestQualF1HolderNativeWriterWorksetUnavailable(t *testing.T) {
	w := sp241SNew(t, "preserve-and-close", "OPEN")
	codec, err := newHolderRecordCodec(w.a.codec, holderSyntheticFieldBytes)
	require.NoError(t, err)
	req := w.request(1)
	req.Body = f2ProfileDecisionBody(t, codec, req, 0, true)
	view, err := w.a.Admit(req)
	require.NoError(t, err)

	n := newSP222Node(t, w.n.shard, false)
	header := n.next(false)
	require.NoError(t, n.begin(header))
	origin, _, _, err := n.imp.ExecutingBlock()
	require.NoError(t, err)
	proof := &f2ProfileCompositionFixture{}
	class := &f1HolderNativeClassFixture{sp222Class: &sp222Class{gas: n.class.gas}, proof: proof}
	class.expectedProfile = class
	host := &nativeHolderProfileHost{finalityHost: (*finalityHost)(n.imp), profile: class, proof: class}
	root, journal := qualSP224State(t, n.store)
	require.ErrorIs(t, host.VerifyHolderProfileComposition(view, origin, nil, nil, req.Body, req.Certificate), state.ErrAccNotFound)
	after, at := qualSP224State(t, n.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, at)
	require.Zero(t, proof.proofCalls)
	// Normal candidate encoding succeeds but the node has not installed
	// the required native class. No actual state or certificate is supplied.
	pk, err := codec.profileKey(req.Holder)
	require.NoError(t, err)
	pbody, err := codec.profileBody(0)
	require.NoError(t, err)
	candidate, err := n.imp.records.encode(pendingFinalCandidate{key: pk, version: 1, body: pbody, origin: origin})
	require.NoError(t, err)
	require.ErrorIs(t, host.Admit(candidate), ErrFinalityImport)
	after, at = qualSP224State(t, n.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, at)
}

// Exercise the actual native import sequence on the existing synthetic
// SP2-22 canonical-result fixture. The account store and writer/promotion
// code are native; the class authority, clock and proof oracle are explicitly
// unit premises, not Programme2 material or actual signer/clearance evidence.
func TestQualF1HolderNativeWriterPromotionAndReopen(t *testing.T) {
	w := sp241SNew(t, "preserve-and-close", "OPEN")
	second := bytes.Clone(w.holder)
	second[0]++
	require.NotEqual(t, w.holder, second)
	require.Equal(t, w.n.shard, w.n.coord.ComputeId(second))
	for _, holder := range [][]byte{w.holder, second} {
		a, err := w.n.store.LoadAccount(holder)
		require.NoError(t, err)
		require.NoError(t, w.n.store.SaveAccount(a))
	}
	w.commit()
	a, in := w.admission(false)
	clock, flags := qualHeaderTimeOwnerAndFlags(t)
	flags.IsFlagEnabledInEpochCalled = func(flag core.EnableEpochFlag, _ uint32) bool { return flag == common.SupernovaFlag }
	require.NoError(t, a.SetHeaderTimeSource(qualClockSource(clock, w.n.store)))
	require.NoError(t, a.SetAuthority(in))
	require.NoError(t, a.SetPlane(in))
	require.NoError(t, a.SetFence(in))

	n := newSP222Node(t, w.n.shard, true)
	n.store = w.n.store
	args := n.imp.args
	args.Accounts = n.store
	args.Marshaller, args.Hasher = a.args.Marshaller, a.args.Hasher
	profile := &f1HolderNativeClassFixture{sp222Class: &sp222Class{gas: n.class.gas},
		firstProfiles:   map[string]bool{string(w.holder): true, string(second): true},
		currentProfiles: make(map[string]holderFinalProfileState)}
	proof := &f2ProfileCompositionFixture{}
	decision := &f1HolderNativeClassFixture{sp222Class: &sp222Class{gas: n.class.gas}, proof: proof, expectedProfile: profile}
	writer, err := NewHolderNativeWriter(a)
	require.NoError(t, err)
	require.NoError(t, writer.BindClassOwners(profile, decision))
	require.NoError(t, a.SetAccount(writer))
	chain, err := blockchain.NewBlockChain(&mock.AppStatusHandlerStub{})
	require.NoError(t, err)
	selectedNativeParent := func() {
		t.Helper()
		root, e := n.store.RootHash()
		require.NoError(t, e)
		require.Zero(t, n.store.JournalLen())
		chain.SetLastExecutionInfo(n.tip, &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
			HeaderHash: n.tipHash, HeaderNonce: n.tip.GetNonce(), HeaderRound: n.tip.GetRound(),
			HeaderEpoch: n.tip.GetEpoch(), RootHash: root,
		}})
	}
	args.HolderPriorChain, args.HolderPriorFlags = chain, flags
	args.RecipientProofTrieDepth = 5 // actual qualContainmentArgs native trie depth
	args.Classes = writer.FinalityClasses()
	args.Activation = func(uint32, uint64) error { return nil }
	n.imp, err = NewFinalityImport(args)
	require.NoError(t, err)
	require.NoError(t, a.BindLocalFinalityAndNativeHolderPolicy(n.imp, writer, 0, 0))
	require.ErrorIs(t, writer.BindClassOwners(profile, decision), ErrHolderDecisionAdmission)
	codec, err := newHolderRecordCodec(a.codec, holderSyntheticFieldBytes)
	require.NoError(t, err)
	reqs := []HolderDecisionRequest{w.request(1), w.request(1)}
	reqs[1].Holder, reqs[1].Class = second, HolderFinancialCrimeDecision
	keys := make([][]byte, 0, 4)
	for i := range reqs {
		req := &reqs[i]
		req.Body = f2ProfileDecisionBody(t, codec, *req, 0, true)
		pk, err := codec.profileKey(req.Holder)
		require.NoError(t, err)
		dk, err := HolderDecisionKey(req.Class, req.Token, req.Holder)
		require.NoError(t, err)
		keys = append(keys, pk, dk)
	}
	charges := 0
	stage := func(req HolderDecisionRequest) {
		t.Helper()
		require.NoError(t, n.imp.records.boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
			return writer.StageOwned(op, req, func(gas uint64) error {
				require.Equal(t, n.class.gas, gas) // existing unit tariff only
				charges++
				return nil
			})
		}))
	}
	open := func(h data.HeaderHandler) *HeaderTimeContext {
		t.Helper()
		selectedNativeParent()
		require.NoError(t, h.SetTimeStamp(20))
		require.NoError(t, n.begin(h))
		ctx, err := clock.Begin(h)
		require.NoError(t, err)
		return ctx
	}
	pending := func(key []byte) []byte {
		t.Helper()
		pk, err := n.imp.records.key("pending", key)
		require.NoError(t, err)
		raw, err := n.imp.records.read(pk)
		require.NoError(t, err)
		return raw
	}
	promote := func(origin data.HeaderHandler, ordered [][]byte) []byte {
		t.Helper()
		carry := n.run(n.next(true))
		m := n.meta([]data.HeaderHandler{carry}, []data.HeaderHandler{origin})
		n.run(n.next(false, m))
		n.run(n.next(false, n.meta(nil, nil)))
		b := n.next(false, n.meta(nil, nil))
		ctx := open(b)
		for _, key := range ordered {
			raw, digest, e := n.imp.Final(key)
			require.NoError(t, e)
			require.NotEmpty(t, raw)
			require.NoError(t, n.imp.verifyCurrentHolderLineage(ctx, key, raw, digest))
		}
		clock.End(ctx)
		root := n.commit(b)
		observed := n.imp.CommittedObservations()
		require.Len(t, observed, len(ordered))
		for i, key := range ordered {
			require.Len(t, observed[i].Logs, 1)
			require.Equal(t, key, observed[i].Logs[0].Topics[0])
		}
		return root
	}
	origin := n.next(false)
	ctx := open(origin)
	// A normal unavailable canonical/resource premise is a refusal before
	// either item or charge. If the original tariff owner cannot fund its
	// second item, the same original journal rolls back the whole pair.
	rootBefore, journalBefore := qualSP224State(t, n.store)
	// Absence in the native account alone is not first-profile evidence.
	delete(profile.firstProfiles, string(w.holder))
	require.ErrorIs(t, n.imp.records.boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		return writer.StageOwned(op, reqs[0], func(uint64) error {
			t.Fatal("unavailable first proof must not charge")
			return nil
		})
	}), ErrHolderDecisionAdmission)
	require.Zero(t, proof.proofCalls)
	profile.firstProfiles[string(w.holder)] = true
	proof.err = ErrHolderDecisionAdmission
	require.ErrorIs(t, n.imp.records.boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		return writer.StageOwned(op, reqs[0], func(uint64) error {
			t.Fatal("unavailable evidence must not charge")
			return nil
		})
	}), ErrHolderDecisionAdmission)
	proof.err = nil
	feeCalls := 0
	require.ErrorIs(t, n.imp.records.boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		return writer.StageOwned(op, reqs[0], func(gas uint64) error {
			require.Equal(t, n.class.gas, gas)
			feeCalls++
			if feeCalls == 2 {
				return ErrHolderDecisionAdmission
			}
			return nil
		})
	}), ErrHolderDecisionAdmission)
	require.Equal(t, 2, feeCalls)
	afterRefusal, journalAfter := qualSP224State(t, n.store)
	require.Equal(t, rootBefore, afterRefusal)
	require.Equal(t, journalBefore, journalAfter)
	for _, req := range reqs {
		stage(req)
	}
	require.Equal(t, 4, charges)
	require.Equal(t, 4, proof.proofCalls)
	// A registered class still refuses unavailable independent current
	// facts; the labelled staging fixture does not provide them.
	_, err = writer.profile.CurrentHolderFinalProfile(ctx, reqs[0].Holder)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	_, err = writer.decision.CurrentHolderFinalState(ctx, HolderDecisionView{})
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	expected := make([][]byte, len(keys))
	manifest := make([][]byte, len(keys))
	for i, key := range keys {
		raw, _, err := n.imp.Final(key)
		require.NoError(t, err)
		require.Empty(t, raw)
		expected[i] = pending(key)
		require.NotEmpty(t, expected[i])
		manifest[i] = args.Hasher.Compute(string(expected[i]))
		// The actual ordered pending work is ordinary unfinalized state,
		// not an authorized current head despite having a valid envelope.
		require.ErrorIs(t, n.imp.verifyCurrentHolderLineage(ctx, key, expected[i], manifest[i]), ErrHolderDecisionAdmission)
	}
	items, err := n.imp.records.originItems(n.hash(origin))
	require.NoError(t, err)
	require.Equal(t, manifest, items)
	clock.End(ctx)
	n.commit(origin)
	root := promote(origin, keys)
	for i, key := range keys {
		raw, _, err := n.imp.Final(key)
		require.NoError(t, err)
		require.Equal(t, expected[i], raw)
	}
	// The single successor is a new decision under the retained profile.
	// It has no second profile registration and is charged exactly once.
	successor := n.next(false)
	ctx = open(successor)
	// The already committed previous native candidate cannot be treated
	// as a member of the next block's ordinary workset.
	host := &nativeHolderProfileHost{finalityHost: (*finalityHost)(n.imp)}
	require.ErrorIs(t, host.Admit(expected[0]), ErrFinalityImport)
	req := reqs[0]
	req.Version = 2
	_, req.Predecessor, err = n.imp.Final(keys[1])
	require.NoError(t, err)
	req.Body = f2ProfileDecisionBody(t, codec, req, 0, true)
	// Current raw native profile is also not independent current evidence.
	beforeCurrent, journalCurrent := qualSP224State(t, n.store)
	require.ErrorIs(t, n.imp.records.boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		return writer.StageOwned(op, req, func(uint64) error {
			t.Fatal("unavailable canonical current proof must not charge")
			return nil
		})
	}), ErrHolderDecisionAdmission)
	afterCurrent, afterJournalCurrent := qualSP224State(t, n.store)
	require.Equal(t, beforeCurrent, afterCurrent)
	require.Equal(t, journalCurrent, afterJournalCurrent)
	// Prior native unit canonical-result/promotion sequence already verified
	// the known expected ordered records; install only that unit premise.
	profile.currentProfiles[string(w.holder)] = holderFinalProfileState{controlEpoch: 0, origin: n.hash(origin), commitment: manifest[0]}
	stage(req)
	require.Equal(t, 5, charges)
	require.Equal(t, 5, proof.proofCalls)
	require.Empty(t, pending(keys[0]))
	expected[1] = pending(keys[1])
	items, err = n.imp.records.originItems(n.hash(successor))
	require.NoError(t, err)
	require.Equal(t, [][]byte{args.Hasher.Compute(string(expected[1]))}, items)
	clock.End(ctx)
	n.commit(successor)
	after := promote(successor, [][]byte{keys[1]})
	require.NotEqual(t, root, after)
	reopened := n.restart(after)
	for i, key := range keys {
		raw, _, err := reopened.imp.Final(key)
		require.NoError(t, err)
		require.Equal(t, expected[i], raw)
	}
	// Reopen the same retained native store and create the exact registered
	// owner and selected local execution parent again. The durable unchanged
	// lineage is only a local read; no independent current class proof is
	// installed on the reopened owner.
	reopenedGate := sp238Gate(t, reopened.store)
	reopenedAdmission, err := NewHolderDecisionAdmission(ArgsHolderDecisionAdmission{
		Accounts: reopened.store, Marshaller: args.Marshaller, Hasher: args.Hasher,
		Coordinator: w.n.coord, RecordBytes: args.MaxRecordBytes, Dependencies: reopenedGate, Setup: &SetupShard{},
	})
	require.NoError(t, err)
	reopenedWriter, err := NewHolderNativeWriter(reopenedAdmission)
	require.NoError(t, err)
	reopenedArgs := args
	reopenedArgs.Accounts, reopenedArgs.Classes = reopened.store, reopenedWriter.FinalityClasses()
	selectedNativeParent()
	reopened.imp, err = NewFinalityImport(reopenedArgs)
	require.NoError(t, err)
	h := reopened.next(false)
	require.NoError(t, h.SetTimeStamp(20))
	require.NoError(t, reopened.begin(h))
	ctx, err = clock.Begin(h)
	require.NoError(t, err)
	for i, key := range keys {
		raw, digest, e := reopened.imp.Final(key)
		require.NoError(t, e)
		require.Equal(t, expected[i], raw)
		require.NoError(t, reopened.imp.verifyCurrentHolderLineage(ctx, key, raw, digest))
	}
	_, err = reopenedWriter.profile.CurrentHolderFinalProfile(ctx, reqs[0].Holder)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	clock.End(ctx)
	reopened.imp.EndBlock(false)
	require.NoError(t, reopened.store.RevertToSnapshot(0))
	// This is native persistence readback, never the F07 canonical gate.
}

// Production registration alone is not admission. These are normal native
// startup/dependency availability states, with no new wire or authority data.
func TestQualF1HolderNativeWriterRegisteredDependencies(t *testing.T) {
	w := sp241SNew(t, "preserve-and-close", "OPEN")
	_, err := NewHolderNativeWriter(nil)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	writer, err := NewHolderNativeWriter(w.a)
	require.NoError(t, err)
	require.ErrorIs(t, writer.BindClassOwners(nil, nil), ErrHolderDecisionAdmission)
	account, err := w.n.store.LoadAccount(w.holder)
	require.NoError(t, err)
	require.NoError(t, w.n.store.SaveAccount(account))
	w.commit()
	req := w.request(1)
	codec, err := newHolderRecordCodec(w.a.codec, holderSyntheticFieldBytes)
	require.NoError(t, err)
	req.Body = f2ProfileDecisionBody(t, codec, req, 0, true)
	_, err = writer.StageOwned(nil, req, nil)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)

	// Before the native importer is bound, the original operation refuses.
	owner, err := NewRollbackContainment(w.n.store)
	require.NoError(t, err)
	require.ErrorIs(t, owner.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		return writer.StageOwned(op, req, func(uint64) error { return nil })
	}), ErrHolderDecisionAdmission)

	n := newSP222Node(t, w.n.shard, true)
	args := n.imp.args
	args.Accounts, args.Marshaller, args.Hasher = w.n.store, w.a.args.Marshaller, w.a.args.Hasher
	args.Classes = writer.FinalityClasses()
	args.Activation = func(uint32, uint64) error { return nil }
	importer, err := NewFinalityImport(args)
	require.NoError(t, err)
	require.NoError(t, w.a.BindLocalFinalityAndNativeHolderPolicy(importer, writer, 0, 0))
	origin, _ := w.n.context.HeaderIdentity()
	require.NoError(t, importer.BeginBlock(qualT42Header(w.n.shard, 1), origin))
	root, journal := qualSP224State(t, w.n.store)
	charges := 0
	require.ErrorIs(t, importer.records.boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		return writer.StageOwned(op, req, func(uint64) error { charges++; return nil })
	}), ErrHolderDecisionAdmission)
	require.Zero(t, charges)
	after, afterJournal := qualSP224State(t, w.n.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, afterJournal)
	_, err = writer.profile.CurrentHolderFinalProfile(w.n.context, req.Holder)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	_, err = writer.decision.CurrentHolderFinalState(w.n.context, HolderDecisionView{})
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	require.Zero(t, writer.profile.FinalizationGas(0, 0))
	require.Zero(t, writer.decision.FinalizationGas(0, 0))
	pk, err := codec.profileKey(req.Holder)
	require.NoError(t, err)
	body, err := codec.profileBody(0)
	require.NoError(t, err)
	// Ordinary class lifecycle checks, with a normal known profile
	// candidate, still refuse until the independent owner is installed.
	require.ErrorIs(t, writer.profile.Admit(pk, 1, nil, body), ErrHolderDecisionAdmission)
	require.ErrorIs(t, writer.profile.admitOwnedHolder(pk, 1, nil, body), ErrHolderDecisionAdmission)
	require.ErrorIs(t, writer.profile.VerifyPromotion(pk, 1, nil, body), ErrHolderDecisionAdmission)
	other, err := NewHolderNativeWriter(w.a)
	require.NoError(t, err)
	view, err := w.a.Admit(req)
	require.NoError(t, err)
	require.ErrorIs(t, writer.decision.VerifyHolderProfileComposition(other.profile, view, origin, nil, nil, req.Body, req.Certificate), ErrHolderDecisionAdmission)
}

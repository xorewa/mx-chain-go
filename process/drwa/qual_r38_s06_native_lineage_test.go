package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/mock"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/dataRetriever/blockchain"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/state/factory"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/trie"
	"github.com/stretchr/testify/require"
)

// A qualification-only synthetic local data fixture. Its scoped writers run
// against real AccountsDB and both native layouts. Neither its header nor the
// fixture mandates attest to canonical withdrawal, independent appointment,
// or external evidence. The actual history gate must remain refused.
func r38S06Reopen(t *testing.T, store *qualNativeStore, flags common.EnableEpochsHandler) *qualNativeStore {
	t.Helper()
	root, err := store.Commit()
	require.NoError(t, err)
	cfg, _ := qualContainmentArgs(t, store.backing)
	cfg.Trie, err = trie.NewTrie(cfg.Trie.GetStorageManager(), cfg.Marshaller, cfg.Hasher, flags, 5)
	require.NoError(t, err)
	cfg.AccountFactory, err = factory.NewAccountCreator(factory.ArgsAccountCreator{
		Hasher: cfg.Hasher, Marshaller: cfg.Marshaller, EnableEpochsHandler: flags,
		StateAccessesCollector: cfg.StateAccessesCollector,
	})
	require.NoError(t, err)
	db, err := state.NewAccountsDB(cfg)
	require.NoError(t, err)
	require.NoError(t, db.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
	return &qualNativeStore{AccountsAdapter: db, backing: store.backing}
}

func TestQualR38S06ScopedNativePriorData(t *testing.T) {
	for _, layout := range []struct {
		name string
		auto bool
	}{{"legacy", false}, {"autobalance", true}} {
		for _, withdrawn := range []bool{false, true} {
			name := "/admitted"
			if withdrawn {
				name = "/withdrawn"
			}
			t.Run(layout.name+name, func(t *testing.T) {
				flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.SupernovaFlag)
				if layout.auto {
					flags.AddActiveFlags(common.AutoBalanceDataTriesFlag, common.FixDataTrieLeafValidationFlag)
				}
				w := qualScopedNew(t)
				rebind := func(store *qualNativeStore) {
					w.store = store
					var err error
					w.boundary, err = NewRollbackContainment(store)
					require.NoError(t, err)
					r := w.records
					w.records, err = newScopedAdmissionRecords(store, w.boundary, r.codec.marshaller, r.codec.hasher,
						r.domain, r.limits, w.mandates, qualClockSource(w.clock, store))
					require.NoError(t, err)
				}
				rebind(r38S06Reopen(t, w.store, flags))
				w.enroll(t)
				w.admit(t)
				if withdrawn {
					require.NoError(t, w.records.withdraw(w.context, w.d, w.withdrawProof()))
				}
				// A second, separately signed synthetic local scope for the SAME
				// issuer lives on the same actual system-account trie. This is
				// not an attestation of either platform's external independence.
				second := qualScopedNew(t)
				second.clock, second.context = w.clock, w.context
				second.d.owner = bytes.Repeat([]byte{5}, len(w.d.owner))
				second.d.program = []byte("synthetic-second-platform")
				second.d.issuer = bytes.Clone(w.d.issuer)
				second.scope = qualRecordFrame([]byte(qualFixtureDomain), second.d.owner, second.d.program)
				second.d.authority = qualScopedHash("VERSION", second.scope, nil, second.versionBody)
				second.mandates.scope = second.scope
				bindSecond := func() {
					second.store, second.boundary = w.store, w.boundary
					r := w.records
					var err error
					second.records, err = newScopedAdmissionRecords(second.store, second.boundary, r.codec.marshaller,
						r.codec.hasher, r.domain, r.limits, second.mandates, qualClockSource(second.clock, second.store))
					require.NoError(t, err)
				}
				bindSecond()
				second.enroll(t)
				second.admit(t)
				require.NoError(t, second.records.withdraw(second.context, second.d, second.withdrawProof()))
				root, err := w.store.Commit()
				require.NoError(t, err)

				// Read only the exact local parent reconstructed by the native
				// owner. Repeat with a new DB/importer; no cached observation.
				w.clock.End(w.context)
				n := newSP222Node(t, core.MetachainShardId, false)
				prior := &block.MetaBlockV3{Nonce: 10, Round: 20, Epoch: 10, ChainID: []byte("synthetic-S06")}
				priorHash := n.hash(prior)
				header := &block.MetaBlockV3{Nonce: 11, Round: 21, Epoch: 10, PrevHash: priorHash, ChainID: prior.ChainID, TimestampMs: 101}
				for _, reopen := range []bool{false, true} {
					if reopen {
						rebind(r38S06Reopen(t, w.store, flags))
						bindSecond()
					}
					chain, err := blockchain.NewMetaChain(&mock.AppStatusHandlerStub{})
					require.NoError(t, err)
					chain.SetLastExecutionInfo(prior, &block.MetaExecutionResult{ExecutionResult: &block.BaseMetaExecutionResult{
						BaseExecutionResult: &block.BaseExecutionResult{HeaderHash: priorHash, HeaderNonce: prior.Nonce,
							HeaderRound: prior.Round, HeaderEpoch: prior.Epoch, RootHash: root},
					}})
					args := n.imp.args
					args.Accounts, args.MetaControlPriorChain, args.MetaControlPriorFlags = w.store, chain, flags
					args.Activation = func(uint32, uint64) error { return nil }
					args.RecipientProofTrieDepth = 5
					f, err := NewFinalityImport(args)
					require.NoError(t, err)
					require.NoError(t, f.BeginBlock(header, n.hash(header)))
					ctx, err := w.clock.Begin(header)
					require.NoError(t, err)
					bodies, err := newAuthorityBodyCodec(w.records.codec, authorityBodyBounds{4096, 2048, 64, 10})
					require.NoError(t, err)
					o, err := newScopedReadmissionNativeOwner(w.records, bodies, w.d.owner, w.d.program, []byte("SYNTHETIC admission"))
					require.NoError(t, err)
					expected := scopedReadmissionHead{id: w.id(), withdrawn: withdrawn}
					assertState := func() {
						t.Helper()
						got, err := w.store.RootHash()
						require.NoError(t, err)
						require.Equal(t, root, got)
						require.Zero(t, w.store.JournalLen())
					}
					observed, err := o.observePriorLegacyWithdrawal(f, ctx, w.scope, w.d.issuer, expected.id)
					if withdrawn {
						require.NoError(t, err)
						require.Equal(t, priorHash, observed.predecessor)
						require.Equal(t, root, observed.root)
						require.Equal(t, w.body(), observed.encoded)
						require.Equal(t, args.Hasher.Compute(string(w.body())), observed.commitment)
					} else {
						require.ErrorIs(t, err, errScopedAdmission)
						require.Equal(t, holderPriorObservation{}, observed)
					}
					assertState()
					secondBodies, err := newAuthorityBodyCodec(second.records.codec, authorityBodyBounds{4096, 2048, 64, 10})
					require.NoError(t, err)
					secondOwner, err := newScopedReadmissionNativeOwner(second.records, secondBodies, second.d.owner, second.d.program, []byte("SYNTHETIC second admission"))
					require.NoError(t, err)
					secondObserved, err := secondOwner.observePriorLegacyWithdrawal(f, ctx, second.scope, second.d.issuer, second.id())
					require.NoError(t, err)
					require.Equal(t, second.body(), secondObserved.encoded)
					require.Equal(t, priorHash, secondObserved.predecessor)
					require.Equal(t, root, secondObserved.root)
					assertState()
					_, err = o.observePriorLegacyWithdrawal(f, ctx, second.scope, second.d.issuer, second.id())
					require.ErrorIs(t, err, errScopedAdmission)
					assertState()
					_, err = secondOwner.observePriorLegacyWithdrawal(f, ctx, w.scope, w.d.issuer, w.id())
					require.ErrorIs(t, err, errScopedAdmission)
					assertState()
					// Exact correspondence checks are read-only and the existing
					// canonical and appointment refusal still stands.
					require.ErrorIs(t, o.VerifyReadmissionHistory(ctx, w.scope, w.d.issuer, expected, true), errReadmissionHistoryUnavailable)
					assertState()
					_, err = o.ReadCompetentReadmissionCoapproval(ctx, w.scope, w.d.issuer)
					require.ErrorIs(t, err, errReadmissionCoapprovalUnappointed)
					assertState()
					for _, refusal := range []struct {
						name              string
						owner             *FinalityImport
						context           *HeaderTimeContext
						scope, issuer, id []byte
						want              error
					}{
						{"foreign scope", f, ctx, []byte("other scope"), w.d.issuer, expected.id, errScopedAdmission},
						{"foreign issuer", f, ctx, w.scope, bytes.Repeat([]byte{3}, len(w.d.issuer)), expected.id, errScopedAdmission},
						{"missing issuer", f, ctx, w.scope, nil, expected.id, errScopedAdmission},
						{"missing identity", f, ctx, w.scope, w.d.issuer, nil, errScopedAdmission},
						{"unavailable importer", nil, ctx, w.scope, w.d.issuer, expected.id, errScopedAdmission},
						{"uninstalled local reader", n.imp, ctx, w.scope, w.d.issuer, expected.id, errScopedAdmission},
						{"shard cannot select metachain data", newSP222Node(t, 0, false).imp, ctx, w.scope, w.d.issuer, expected.id, errScopedAdmission},
						{"missing context", f, nil, w.scope, w.d.issuer, expected.id, ErrInactiveHeaderTime},
					} {
						t.Run(refusal.name, func(t *testing.T) {
							got, err := o.observePriorLegacyWithdrawal(refusal.owner, refusal.context, refusal.scope, refusal.issuer, refusal.id)
							require.ErrorIs(t, err, refusal.want)
							require.Equal(t, holderPriorObservation{}, got)
							assertState()
						})
					}
					// The same exact context cannot read a different live account owner.
					otherArgs := args
					otherArgs.Accounts = n.store
					other, err := NewFinalityImport(otherArgs)
					require.NoError(t, err)
					_, err = o.observePriorLegacyWithdrawal(other, ctx, w.scope, w.d.issuer, expected.id)
					require.ErrorIs(t, err, errScopedAdmission)
					assertState()
					// The bound on the native key derivation also applies when an
					// otherwise well-framed synthetic scope has no representable
					// historical index. It must not fall back to another scope.
					longProgramme := bytes.Repeat([]byte{'p'}, w.records.codec.maxBytes-len(w.records.domain)-len(w.d.owner)-8)
					large, err := newScopedReadmissionNativeOwner(w.records, bodies, w.d.owner, longProgramme, []byte("SYNTHETIC bounded scope"))
					require.NoError(t, err)
					_, err = large.observePriorLegacyWithdrawal(f, ctx, large.sc, w.d.issuer, expected.id)
					require.ErrorIs(t, err, errInvalidRegistrationRecord)
					assertState()
					wrong := expected
					wrong.id = bytes.Repeat([]byte{0}, len(expected.id))
					_, err = o.observePriorLegacyWithdrawal(f, ctx, w.scope, w.d.issuer, wrong.id)
					require.ErrorIs(t, err, errScopedAdmission)
					assertState()
					if withdrawn {
						// A smaller synthetic reader bound cannot silently truncate
						// the already stored decision or return a partial observation.
						bounded := args
						bounded.MaxRecordBytes = 64
						require.Greater(t, len(w.body()), bounded.MaxRecordBytes)
						limited, err := NewFinalityImport(bounded)
						require.NoError(t, err)
						require.NoError(t, limited.BeginBlock(header, n.hash(header)))
						got, err := o.observePriorLegacyWithdrawal(limited, ctx, w.scope, w.d.issuer, expected.id)
						require.ErrorIs(t, err, errScopedAdmission)
						require.Equal(t, holderPriorObservation{}, got)
						assertState()
						limited.EndBlock(false)

						// If the native chain advances after the prior was selected,
						// it no longer corresponds to this executing context.
						chain.SetLastExecutionInfo(header, &block.MetaExecutionResult{ExecutionResult: &block.BaseMetaExecutionResult{
							BaseExecutionResult: &block.BaseExecutionResult{HeaderHash: n.hash(header), HeaderNonce: header.Nonce,
								HeaderRound: header.Round, HeaderEpoch: header.Epoch, RootHash: root},
						}})
						got, err = o.observePriorLegacyWithdrawal(f, ctx, w.scope, w.d.issuer, expected.id)
						require.ErrorIs(t, err, ErrFinalityImport)
						require.Equal(t, holderPriorObservation{}, got)
						assertState()
					}
					f.EndBlock(false)
					_, err = o.observePriorLegacyWithdrawal(f, ctx, w.scope, w.d.issuer, expected.id)
					require.ErrorIs(t, err, ErrHolderDecisionAdmission)
					assertState()
					w.clock.End(ctx)
					_, err = o.observePriorLegacyWithdrawal(f, ctx, w.scope, w.d.issuer, expected.id)
					require.ErrorIs(t, err, ErrInactiveHeaderTime)
					assertState()
				}
			})
		}
	}
}

// Rebind the already existing synthetic scoped-record component to the real
// selected trie layout before the next native writer runs. The versioned
// component's history and coapproval remain explicitly synthetic fixtures;
// this tests only the legacy DATA reader's refusal, not positive admission.
func r38S06RebindScoped(t *testing.T, w *qualScopedFixture, flags common.EnableEpochsHandler) {
	t.Helper()
	w.store = r38S06Reopen(t, w.store, flags)
	var err error
	w.boundary, err = NewRollbackContainment(w.store)
	require.NoError(t, err)
	r := w.records
	w.records, err = newScopedAdmissionRecords(w.store, w.boundary, r.codec.marshaller, r.codec.hasher,
		r.domain, r.limits, w.mandates, qualClockSource(w.clock, w.store))
	require.NoError(t, err)
}

// Observe a freshly committed root at the native owner's exact execution
// parent. Leave the evaluated time active for the next component operation.
func r38S06CheckCommittedLegacy(t *testing.T, w *qualScopedFixture, flags common.EnableEpochsHandler,
	id, body []byte, want error) {
	t.Helper()
	root, err := w.store.Commit()
	require.NoError(t, err)
	r38S06RebindScoped(t, w, flags)
	n := newSP222Node(t, core.MetachainShardId, false)
	chain, err := blockchain.NewMetaChain(&mock.AppStatusHandlerStub{})
	require.NoError(t, err)
	prior := &block.MetaBlockV3{Nonce: 10, Round: 20, Epoch: 10, ChainID: []byte("synthetic-S06")}
	priorHash := n.hash(prior)
	header := &block.MetaBlockV3{Nonce: 11, Round: 21, Epoch: 10, PrevHash: priorHash, ChainID: prior.ChainID, TimestampMs: 101}
	chain.SetLastExecutionInfo(prior, &block.MetaExecutionResult{ExecutionResult: &block.BaseMetaExecutionResult{
		BaseExecutionResult: &block.BaseExecutionResult{HeaderHash: priorHash, HeaderNonce: prior.Nonce,
			HeaderRound: prior.Round, HeaderEpoch: prior.Epoch, RootHash: root},
	}})
	args := n.imp.args
	args.Accounts, args.MetaControlPriorChain, args.MetaControlPriorFlags = w.store, chain, flags
	args.Activation = func(uint32, uint64) error { return nil }
	args.RecipientProofTrieDepth = 5
	f, err := NewFinalityImport(args)
	require.NoError(t, err)
	require.NoError(t, f.BeginBlock(header, n.hash(header)))
	defer f.EndBlock(false)
	w.clock.End(w.context)
	w.context, err = w.clock.Begin(header)
	require.NoError(t, err)
	bodies, err := newAuthorityBodyCodec(w.records.codec, authorityBodyBounds{4096, 2048, 64, 10})
	require.NoError(t, err)
	owner, err := newScopedReadmissionNativeOwner(w.records, bodies, w.d.owner, w.d.program, []byte("synthetic admission"))
	require.NoError(t, err)
	before, journal := qualSP224State(t, w.store)
	require.Equal(t, root, before)
	require.Zero(t, journal)
	got, err := owner.observePriorLegacyWithdrawal(f, w.context, w.scope, w.d.issuer, id)
	if want == nil {
		require.NoError(t, err)
		require.Equal(t, body, got.encoded)
		require.Equal(t, priorHash, got.predecessor)
		require.Equal(t, root, got.root)
	} else {
		require.ErrorIs(t, err, want)
		require.Equal(t, holderPriorObservation{}, got)
	}
	after, afterJournal := qualSP224State(t, w.store)
	require.Equal(t, before, after)
	require.Equal(t, journal, afterJournal)

	// The selected-history phase reader must apply the same refusal to
	// these actual retained records, rather than treating either as absent.
	phase, err := owner.readScopedLegacyHistoryPhase(f.metaControlPrior, root, w.scope, w.d.issuer, id, body)
	if want == nil {
		require.NoError(t, err)
		require.Equal(t, scopedHistoryWithdrawn, phase)
	} else {
		require.ErrorIs(t, err, want)
		require.Equal(t, scopedHistoryAbsent, phase)
	}
	after, afterJournal = qualSP224State(t, w.store)
	require.Equal(t, before, after)
	require.Equal(t, journal, afterJournal)
}

func TestQualR38S06LegacyPriorExcludesVersionedStanding(t *testing.T) {
	for _, layout := range []struct {
		name string
		auto bool
	}{{"legacy", false}, {"autobalance", true}} {
		t.Run(layout.name, func(t *testing.T) {
			flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.SupernovaFlag)
			if layout.auto {
				flags.AddActiveFlags(common.AutoBalanceDataTriesFlag, common.FixDataTrieLeafValidationFlag)
			}
			w := qualSP231ReadmissionNew(t)
			r38S06CheckCommittedLegacy(t, w.f, flags, w.f.id(), w.f.body(), nil)

			// Use the retained versioned component writer and its explicitly
			// synthetic test inputs. No independent authority is supplied to
			// the legacy DATA reader, and no ingress is enabled.
			w.h.context = w.f.context
			require.NoError(t, w.execute(w.d, w.d.issuer, w.evidence(w.d, scopedReadmissionPurpose), true))
			r38S06RebindScoped(t, w.f, flags)
			key, err := w.f.records.readmissionHeadKey(w.f.scope, w.f.d.issuer)
			require.NoError(t, err)
			account, err := w.f.store.GetExistingAccount(core.SystemAccountAddress)
			require.NoError(t, err)
			user := account.(state.UserAccountHandler)
			value, _, err := user.RetrieveValue(key)
			require.NoError(t, err)
			require.Equal(t, w.f.records.encodeReadmissionHead(scopedReadmissionHead{1, 1, w.id(w.d), false}), value)
			// Confirm the head was actually written to the intended physical
			// layout. The old layout and auto-balanced layout cannot be
			// accidentally testing the same physical lookup.
			dataTrie := user.DataTrie().(common.Trie)
			raw, _, err := dataTrie.Get(key)
			require.NoError(t, err)
			hashed, _, err := dataTrie.Get(w.f.records.codec.hasher.Compute(string(key)))
			require.NoError(t, err)
			if layout.auto {
				require.Empty(t, raw)
				require.NotEmpty(t, hashed)
			} else {
				require.NotEmpty(t, raw)
				require.Empty(t, hashed)
			}
			// The original legacy decision and tombstone remain exact.
			// Therefore the physical V1 standing, not a missing legacy body,
			// is the condition that must refuse the observation.
			require.Equal(t, w.f.body(), sp238Tombstone(t, w.f, w.f.d))
			stored, _, err := user.RetrieveValue(w.f.records.key("decision", w.f.id()))
			require.NoError(t, err)
			require.Equal(t, w.f.body(), stored)
			r38S06CheckCommittedLegacy(t, w.f, flags, w.f.id(), w.f.body(), ErrHolderDecisionAdmission)
		})
	}
}

func TestQualR38S06LegacyPriorRequiresMatchingTombstone(t *testing.T) {
	for _, layout := range []struct {
		name string
		auto bool
	}{{"legacy", false}, {"autobalance", true}} {
		t.Run(layout.name, func(t *testing.T) {
			flags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.SupernovaFlag)
			if layout.auto {
				flags.AddActiveFlags(common.AutoBalanceDataTriesFlag, common.FixDataTrieLeafValidationFlag)
			}
			w := qualScopedNew(t)
			r38S06RebindScoped(t, w, flags)
			w.enroll(t)
			w.admit(t)
			first := w.d
			firstID, firstBody := w.id(), w.body()
			w.d.version = []byte("synthetic-second-decision")
			w.d.commitment = []byte("synthetic-second-commitment")
			w.admit(t)
			secondID, secondBody := w.id(), w.body()
			require.NoError(t, w.records.withdraw(w.context, w.d, w.withdrawProof()))
			// A legitimate scope-wide withdrawal can leave another legacy
			// version with its immutable decision but no own tombstone.
			// That inconsistent pair for this exact DATA request is not a
			// canonical withdrawal of the named predecessor.
			r38S06RebindScoped(t, w, flags)
			require.Equal(t, sp238Withdrawn, sp238Standing(t, w, w.d.issuer))
			require.Equal(t, secondBody, sp238Tombstone(t, w, w.d))
			require.Empty(t, sp238Tombstone(t, w, first))
			account, err := w.store.GetExistingAccount(core.SystemAccountAddress)
			require.NoError(t, err)
			value, _, err := account.(state.UserAccountHandler).RetrieveValue(w.records.key("decision", firstID))
			require.NoError(t, err)
			require.Equal(t, firstBody, value)
			r38S06CheckCommittedLegacy(t, w, flags, secondID, secondBody, nil)
			r38S06CheckCommittedLegacy(t, w, flags, firstID, firstBody, errScopedAdmission)
		})
	}
}

package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/mock"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever/blockchain"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/state/dataTrieValue"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/stretchr/testify/require"
)

// Labelled synthetic component transport. Roots here are the exact native
// account commits made by this fixture, not proof of authentic history.
// The production selected-history implementation is independently exercised
// by factory/processing TestNativeAcceptedHistorySelectedPath.
type r38SyntheticScopedHistory struct {
	*sp222Source
	binding           NativeInitialPlaneBinding
	roots             [][]byte
	unavailable       error
	proofUnavailable  error
	resultUnavailable error
	afterSelected     func()
}

func (s *r38SyntheticScopedHistory) VerifyNativeInitialCanonicalHistory(binding NativeInitialPlaneBinding) error {
	if !s.binding.equal(binding) {
		return ErrFinalityImport
	}
	return s.unavailable
}

func (s *r38SyntheticScopedHistory) VerifyNativeInitialSelectedState(binding NativeInitialPlaneBinding, verify func([]byte, bool) error) error {
	if err := s.VerifyNativeInitialCanonicalHistory(binding); err != nil {
		return err
	}
	for i, root := range s.roots {
		if err := verify(bytes.Clone(root), i == len(s.roots)-1); err != nil {
			return err
		}
	}
	if s.afterSelected != nil {
		s.afterSelected()
	}
	return nil
}

func (s *r38SyntheticScopedHistory) Proof(shard uint32, hash []byte) (data.HeaderProofHandler, error) {
	if s.proofUnavailable != nil {
		return nil, s.proofUnavailable
	}
	return s.sp222Source.Proof(shard, hash)
}

func (s *r38SyntheticScopedHistory) ExecutionResult(hash []byte, epoch uint32) ([]byte, error) {
	if s.resultUnavailable != nil {
		return nil, s.resultUnavailable
	}
	return s.sp222Source.ExecutionResult(hash, epoch)
}

// Native read-service outage controls. Both delegate successful reads to
// the original committed store and never synthesize a record or authority.
type r38S06HistoryRootUnavailable struct {
	state.AccountsAdapter
	root  []byte
	calls int
}

func (s *r38S06HistoryRootUnavailable) GetTrie(root []byte) (common.Trie, error) {
	if bytes.Equal(root, s.root) {
		s.calls++
		return nil, errF2PriorUnavailable
	}
	return s.AccountsAdapter.GetTrie(root)
}

type r38S06HistoryLeafCodecUnavailable struct {
	marshal.Marshalizer
	calls       int
	unavailable bool
}

func (c *r38S06HistoryLeafCodecUnavailable) Unmarshal(v interface{}, raw []byte) error {
	if _, ok := v.(*dataTrieValue.TrieLeafData); ok {
		c.calls++
		if c.unavailable {
			return errF2PriorUnavailable
		}
	}
	return c.Marshalizer.Unmarshal(v, raw)
}

func TestQualR38S06SyntheticSelectedLegacyWithdrawal(t *testing.T) {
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
			w.store = r38S06Reopen(t, w.store, flags)
			root, err := w.store.RootHash()
			require.NoError(t, err)
			genesis := &block.MetaBlock{Nonce: 29, Round: 39, Epoch: 10, ChainID: []byte("unit-chain"), RootHash: root, RandSeed: []byte{29}}
			n := newSP222Node(t, core.MetachainShardId, false)
			args := n.imp.args
			deployment := f2InitialDeploymentFixture(t, args, genesis, genesis.ChainID)
			chain, err := blockchain.NewMetaChain(&mock.AppStatusHandlerStub{})
			require.NoError(t, err)
			require.NoError(t, chain.SetGenesisHeader(genesis))
			chain.SetGenesisHeaderHash(n.hash(genesis))
			rebind := func() {
				w.boundary, err = NewRollbackContainment(w.store)
				require.NoError(t, err)
				r := w.records
				w.records, err = newScopedAdmissionRecords(w.store, w.boundary, r.codec.marshaller, r.codec.hasher,
					deployment.Domain(), r.limits, w.mandates, qualClockSource(w.clock, w.store))
				require.NoError(t, err)
			}
			rebind()
			w.scope, err = w.records.scope(w.d.owner, w.d.program)
			require.NoError(t, err)
			w.mandates.scope = w.scope
			w.d.authority, err = w.records.digest("VERSION", w.scope, nil, w.versionBody)
			require.NoError(t, err)
			w.clock.End(w.context)
			n.legacy, n.metaTip, n.metaHsh = n.hash(genesis), nil, nil
			n.src.headers[string(n.legacy)] = genesis
			roots := [][]byte{root}
			var last data.HeaderHandler = genesis
			var lastHash = n.hash(genesis)
			var result *block.MetaExecutionResult
			advance := func() *block.MetaBlockV3 {
				h := &block.MetaBlockV3{Nonce: last.GetNonce() + 1, Round: last.GetRound() + 1, Epoch: 10, ChainID: genesis.ChainID,
					PrevHash: lastHash, PrevRandSeed: last.GetRandSeed(), RandSeed: []byte{byte(last.GetNonce() + 1)}, TimestampMs: 100}
				if result != nil {
					h.ExecutionResults = []*block.MetaExecutionResult{result}
					raw, e := n.mar.Marshal(result)
					require.NoError(t, e)
					n.src.results[string(result.GetHeaderHash())] = raw
					n.src.resultEpoch[string(result.GetHeaderHash())] = result.GetHeaderEpoch()
				}
				return h
			}
			commit := func(h *block.MetaBlockV3) {
				next, e := w.store.Commit()
				require.NoError(t, e)
				roots = append(roots, next)
				last, lastHash = h, n.hold(h)
				result = &block.MetaExecutionResult{ExecutionResult: &block.BaseMetaExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
					HeaderHash: lastHash, HeaderNonce: h.Nonce, HeaderRound: h.Round, HeaderEpoch: h.Epoch, RootHash: next,
				}}}
				chain.SetLastExecutionInfo(h, result)
			}
			admission := advance()
			w.context, err = w.clock.Begin(admission)
			require.NoError(t, err)
			require.NoError(t, w.records.install(w.context, w.d.owner, w.d.program, nil, w.versionBody, w.mandates.proof("ENROLL", nil, w.d.authority)))
			_, body, err := w.records.decisionBody(w.d)
			require.NoError(t, err)
			id, err := w.records.decisionID(w.scope, w.d)
			require.NoError(t, err)
			payload, err := w.records.digest("ADMISSION", body)
			require.NoError(t, err)
			require.NoError(t, w.records.admit(w.context, w.d, w.mandates.proof("ADMISSION", w.d.authority, payload)))
			commit(admission)
			w.clock.End(w.context)
			withdrawal := advance()
			w.context, err = w.clock.Begin(withdrawal)
			require.NoError(t, err)
			payload, err = w.records.digest("WITHDRAW", w.scope, id, body, w.d.authority)
			require.NoError(t, err)
			require.NoError(t, w.records.withdraw(w.context, w.d, w.mandates.proof("WITHDRAW", w.d.authority, payload)))
			commit(withdrawal)
			withdrawalRoot := bytes.Clone(result.GetRootHash())
			withdrawalHash := bytes.Clone(lastHash)
			w.clock.End(w.context)
			// The next native carrier and two selected descendants retain the
			// exact result. Later ordinary updates distinguish current root
			// from the withdrawal's committed root.
			for i := 0; i < 3; i++ {
				h := advance()
				qualRecordPut(t, w.store, []byte("synthetic-ordinary-history"), []byte{byte(i + 1)})
				commit(h)
			}
			executing := advance()
			priorRoot := bytes.Clone(result.GetRootHash())
			require.NotEqual(t, withdrawalRoot, priorRoot)
			// Reverse the sequence exactly as the production selected-state
			// walk visits parent-to-genesis roots.
			for i, j := 0, len(roots)-1; i < j; i, j = i+1, j-1 {
				roots[i], roots[j] = roots[j], roots[i]
			}
			source := &r38SyntheticScopedHistory{sp222Source: n.src, roots: roots, binding: NativeInitialPlaneBinding{
				Shard: core.MetachainShardId, Executing: n.hash(executing), Predecessor: lastHash, Root: priorRoot,
				Domain: deployment.Domain(), GenesisHash: n.hash(genesis), GenesisRoot: genesis.RootHash,
			}}
			minimum := qualDRWADevelopmentMinimumGenesis(t)
			args.MetaControlInitial = &ArgsMetaControlInitial{Minimum: config.DRWAMinimumGenesis{ProfileDigest: minimum.profileDigest, ReleaseDigest: minimum.releaseDigest,
				MaxEverTokens: minimum.maxEverTokens, RegistryProofBytes: minimum.registryProofBytes},
				DomainSource: deployment.Domain, ChainID: genesis.ChainID}
			args.MetaControlPriorChain, args.MetaControlPriorFlags = chain, flags
			args.InitialPlaneDeploymentIdentity = func() *DeploymentIdentity { return deployment }
			args.RecipientEvidenceBytes, args.RecipientProofTrieDepth = 1<<20, 5 // synthetic component bound, not a selected envelope
			args.Activation = func(uint32, uint64) error { return nil }
			args.Source = source
			for _, reopen := range []bool{false, true} {
				if reopen {
					w.store = r38S06Reopen(t, w.store, flags)
					rebind()
				}
				args.Accounts = w.store
				f, e := NewFinalityImport(args)
				require.NoError(t, e)
				require.NoError(t, f.BeginBlock(executing, n.hash(executing)))
				ctx, e := w.clock.Begin(executing)
				require.NoError(t, e)
				bodies, e := newAuthorityBodyCodec(w.records.codec, authorityBodyBounds{4096, 2048, 64, 10})
				require.NoError(t, e)
				o, e := newScopedReadmissionNativeOwner(w.records, bodies, w.d.owner, w.d.program, []byte("synthetic-history-only"))
				require.NoError(t, e)
				assertUnchanged := func() {
					t.Helper()
					got, e := w.store.RootHash()
					require.NoError(t, e)
					require.Equal(t, priorRoot, got)
					require.Zero(t, w.store.JournalLen())
				}
				observed, e := o.observeSelectedLegacyWithdrawal(f, ctx, w.scope, w.d.issuer, id)
				require.NoError(t, e)
				require.Equal(t, scopedLegacyWithdrawalOrigin{withdrawalHash, withdrawalRoot}, observed)
				assertUnchanged()
				// Unavailable local identity and proof services cannot replace
				// the actual selected native state.
				refuse := func(want error) {
					t.Helper()
					got, e := o.observeSelectedLegacyWithdrawal(f, ctx, w.scope, w.d.issuer, id)
					require.ErrorIs(t, e, want)
					require.Empty(t, got)
					assertUnchanged()
				}
				got, e := o.observeSelectedLegacyWithdrawal(f, ctx, w.scope, w.d.issuer, nil)
				require.ErrorIs(t, e, errScopedAdmission)
				require.Empty(t, got)
				assertUnchanged()
				domainSource := f.metaControlInitial.domainSource
				f.metaControlInitial.domainSource = func() []byte { return nil }
				refuse(ErrFinalityImport)
				f.metaControlInitial.domainSource = domainSource
				identitySource := f.args.InitialPlaneDeploymentIdentity
				f.args.InitialPlaneDeploymentIdentity = nil
				refuse(ErrFinalityImport)
				f.args.InitialPlaneDeploymentIdentity = identitySource
				// The selected deployment must remain available after the
				// canonical result read, not just at its initial binding.
				identityReads := 0
				f.args.InitialPlaneDeploymentIdentity = func() *DeploymentIdentity {
					identityReads++
					if identityReads == 2 {
						return nil
					}
					return identitySource()
				}
				refuse(ErrFinalityImport)
				require.Equal(t, 2, identityReads)
				f.args.InitialPlaneDeploymentIdentity = identitySource
				recovered, e := o.observeSelectedLegacyWithdrawal(f, ctx, w.scope, w.d.issuer, id)
				require.NoError(t, e)
				require.Equal(t, scopedLegacyWithdrawalOrigin{withdrawalHash, withdrawalRoot}, recovered)
				assertUnchanged()
				source.proofUnavailable = errF2PriorUnavailable
				refuse(errF2PriorUnavailable)
				source.proofUnavailable = nil
				source.resultUnavailable = errF2PriorUnavailable
				refuse(errF2PriorUnavailable)
				source.resultUnavailable = nil
				// Bound the real retained decision by a smaller synthetic
				// record limit. No value or key in the native store changes.
				tooSmall := args
				tooSmall.MaxRecordBytes = len(body) - 1
				bounded := newNativeExecutionPriorReader(tooSmall, chain, flags)
				require.NotNil(t, bounded)
				phase, e := o.readScopedLegacyHistoryPhase(bounded, withdrawalRoot, w.scope, w.d.issuer, id, body)
				require.ErrorIs(t, e, errScopedAdmission)
				require.Equal(t, scopedHistoryAbsent, phase)
				assertUnchanged()

				// A native encoding service may be unavailable even when the
				// committed account trie and exact record are retained. Use
				// the existing test availability fault, with all successful
				// calls delegated to the same original marshaller. The
				// independent native trie reader remains unchanged.
				fault := &f2CovMarshalFault{Marshalizer: w.records.codec.marshaller, err: errF2PriorUnavailable}
				faultRecords, e := newScopedAdmissionRecords(w.store, w.boundary, fault, w.records.codec.hasher,
					deployment.Domain(), w.records.limits, w.mandates, qualClockSource(w.clock, w.store))
				require.NoError(t, e)
				faultBodies, e := newAuthorityBodyCodec(faultRecords.codec, authorityBodyBounds{4096, 2048, 64, 10})
				require.NoError(t, e)
				faultOwner, e := newScopedReadmissionNativeOwner(faultRecords, faultBodies, w.d.owner, w.d.program, []byte("synthetic-history-only"))
				require.NoError(t, e)
				fault.calls = 0
				phase, e = faultOwner.readScopedLegacyHistoryPhase(f.metaControlPrior, withdrawalRoot, w.scope, w.d.issuer, id, body)
				require.NoError(t, e)
				require.Equal(t, scopedHistoryWithdrawn, phase)
				require.Equal(t, 2, fault.calls)
				assertUnchanged()
				for _, at := range []int{1, 2} {
					fault.calls, fault.failAt = 0, at
					phase, e = faultOwner.readScopedLegacyHistoryPhase(f.metaControlPrior, withdrawalRoot, w.scope, w.d.issuer, id, body)
					require.ErrorIs(t, e, errF2PriorUnavailable, "native framing call %d", at)
					require.Equal(t, scopedHistoryAbsent, phase)
					require.Equal(t, at, fault.calls)
					assertUnchanged()
				}
				fault.calls, fault.failAt = 0, 0
				phase, e = faultOwner.readScopedLegacyHistoryPhase(f.metaControlPrior, withdrawalRoot, w.scope, w.d.issuer, id, body)
				require.NoError(t, e)
				require.Equal(t, scopedHistoryWithdrawn, phase)
				require.Equal(t, 2, fault.calls)
				assertUnchanged()

				if layout.auto {
					// The native AutoBalance leaf decoder may become
					// unavailable independently of trie reconstruction.
					codec := &r38S06HistoryLeafCodecUnavailable{Marshalizer: args.Marshaller}
					localArgs := args
					localArgs.Marshaller = codec
					reader := newNativeExecutionPriorReader(localArgs, chain, flags)
					require.NotNil(t, reader)
					phase, e := o.readScopedLegacyHistoryPhase(reader, withdrawalRoot, w.scope, w.d.issuer, id, body)
					require.NoError(t, e)
					require.Equal(t, scopedHistoryWithdrawn, phase)
					require.Positive(t, codec.calls)
					assertUnchanged()
					codec.calls, codec.unavailable = 0, true
					phase, e = o.readScopedLegacyHistoryPhase(reader, withdrawalRoot, w.scope, w.d.issuer, id, body)
					require.ErrorIs(t, e, errF2PriorUnavailable)
					require.Equal(t, scopedHistoryAbsent, phase)
					require.Equal(t, 1, codec.calls)
					assertUnchanged()

					// A reader with the legacy layout active cannot interpret
					// an existing native hashed record as an absent raw key.
					// No record is written or changed to exercise this.
					legacyFlags := enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.SupernovaFlag)
					legacyReader := newNativeExecutionPriorReader(args, chain, legacyFlags)
					require.NotNil(t, legacyReader)
					phase, e = o.readScopedLegacyHistoryPhase(legacyReader, withdrawalRoot, w.scope, w.d.issuer, id, body)
					require.ErrorIs(t, e, ErrHolderDecisionAdmission)
					require.Equal(t, scopedHistoryAbsent, phase)
					assertUnchanged()
					phase, e = o.readScopedLegacyHistoryPhase(f.metaControlPrior, withdrawalRoot, w.scope, w.d.issuer, id, body)
					require.NoError(t, e)
					require.Equal(t, scopedHistoryWithdrawn, phase)
					assertUnchanged()
				}

				// After a successful prior read, a retained older root may
				// be unavailable. The detached read must propagate the
				// original native owner's error in the composed observation.
				historicalStore := f.metaControlPrior.codec.state.accounts
				historyFault := &r38S06HistoryRootUnavailable{AccountsAdapter: historicalStore, root: roots[len(roots)-2]}
				f.metaControlPrior.codec.state.accounts = historyFault
				refuse(errF2PriorUnavailable)
				require.Equal(t, 1, historyFault.calls)
				f.metaControlPrior.codec.state.accounts = historicalStore

				// The synthetic transport below is a component contract
				// input only. Its incomplete and out-of-order sequences
				// contain solely actual committed roots of this fixture.
				// Neither can establish observed native history.
				skippedAdmission := append([][]byte(nil), roots...)
				skippedAdmission[len(roots)-2] = roots[len(roots)-1]
				source.roots = skippedAdmission
				refuse(errReadmissionHistoryUnavailable)
				outOfOrder := append([][]byte(nil), roots...)
				outOfOrder[1], outOfOrder[len(roots)-2] = outOfOrder[len(roots)-2], outOfOrder[1]
				source.roots = outOfOrder
				refuse(errReadmissionHistoryUnavailable)
				source.roots = roots

				// A native execution parent may cease to be the selected
				// one after the detached history and P13 data have been read.
				priorResult := result
				source.afterSelected = func() {
					chain.SetLastExecutionInfo(executing, &block.MetaExecutionResult{ExecutionResult: &block.BaseMetaExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
						HeaderHash: n.hash(executing), HeaderNonce: executing.Nonce, HeaderRound: executing.Round, HeaderEpoch: executing.Epoch, RootHash: priorRoot,
					}}})
				}
				refuse(ErrFinalityImport)
				source.afterSelected = nil
				chain.SetLastExecutionInfo(last, priorResult)

				// End the actual evaluated header lease between the native
				// prior observation and the history coordinate read.
				f.args.InitialPlaneDeploymentIdentity = func() *DeploymentIdentity {
					w.clock.End(ctx)
					return identitySource()
				}
				refuse(errReadmissionHistoryUnavailable)
				f.args.InitialPlaneDeploymentIdentity = identitySource
				ctx, e = w.clock.Begin(executing)
				require.NoError(t, e)
				recovered, e = o.observeSelectedLegacyWithdrawal(f, ctx, w.scope, w.d.issuer, id)
				require.NoError(t, e)
				require.Equal(t, scopedLegacyWithdrawalOrigin{withdrawalHash, withdrawalRoot}, recovered)
				assertUnchanged()

				// A successful data observation cannot open either gate.
				require.ErrorIs(t, o.VerifyReadmissionHistory(ctx, w.scope, w.d.issuer, scopedReadmissionHead{id: id, withdrawn: true}, true), errReadmissionHistoryUnavailable)
				assertUnchanged()
				_, e = o.ReadCompetentReadmissionCoapproval(ctx, w.scope, w.d.issuer)
				require.ErrorIs(t, e, errReadmissionCoapprovalUnappointed)
				assertUnchanged()
				source.unavailable = errF2PriorUnavailable
				observed, e = o.observeSelectedLegacyWithdrawal(f, ctx, w.scope, w.d.issuer, id)
				require.ErrorIs(t, e, errF2PriorUnavailable)
				require.Empty(t, observed)
				assertUnchanged()
				source.unavailable = nil
				// The same native store without its selected-history supplier
				// cannot answer canonical ancestry.
				f.args.Source = n.src
				observed, e = o.observeSelectedLegacyWithdrawal(f, ctx, w.scope, w.d.issuer, id)
				require.ErrorIs(t, e, errReadmissionHistoryUnavailable)
				require.Empty(t, observed)
				assertUnchanged()
				f.args.Source = source
				source.failure = errF2PriorUnavailable
				observed, e = o.observeSelectedLegacyWithdrawal(f, ctx, w.scope, w.d.issuer, id)
				require.ErrorIs(t, e, errF2PriorUnavailable)
				require.Empty(t, observed)
				assertUnchanged()
				source.failure = nil
				n.oracle.failure = errF2PriorUnavailable
				observed, e = o.observeSelectedLegacyWithdrawal(f, ctx, w.scope, w.d.issuer, id)
				require.ErrorIs(t, e, errF2PriorUnavailable)
				require.Empty(t, observed)
				assertUnchanged()
				n.oracle.failure = nil
				// The source's missing retention cannot be treated as a
				// successfully observed empty history.
				source.roots = roots[:len(roots)-1]
				observed, e = o.observeSelectedLegacyWithdrawal(f, ctx, w.scope, w.d.issuer, id)
				require.ErrorIs(t, e, errReadmissionHistoryUnavailable)
				require.Empty(t, observed)
				assertUnchanged()
				source.roots = roots
				// A separately constructed component with insufficient
				// synthetic evidence capacity refuses rather than truncating.
				consumer, e := n.mar.Marshal(executing)
				require.NoError(t, e)
				parent, e := n.mar.Marshal(last)
				require.NoError(t, e)
				// Measure the exact headers the accepted component used. These
				// exhausted budgets refuse before, during and after the walk.
				headerBytes := len(consumer)
				for h := last; ; {
					raw, e := n.mar.Marshal(h)
					require.NoError(t, e)
					headerBytes += len(raw)
					if h.GetNonce() == withdrawal.Nonce {
						break
					}
					h = n.src.headers[string(h.GetPrevHash())]
					require.NotNil(t, h)
				}
				for _, budget := range []int{1, len(consumer) + 1, len(consumer) + len(parent), headerBytes} {
					limitedArgs := args
					limitedArgs.RecipientEvidenceBytes = budget
					limited, e := NewFinalityImport(limitedArgs)
					require.NoError(t, e)
					require.NoError(t, limited.BeginBlock(executing, n.hash(executing)))
					observed, e = o.observeSelectedLegacyWithdrawal(limited, ctx, w.scope, w.d.issuer, id)
					require.ErrorIs(t, e, errReadmissionHistoryUnavailable, "budget %d", budget)
					require.Empty(t, observed)
					assertUnchanged()
					limited.EndBlock(false)
				}
				f.EndBlock(false)
				_, _, _, inactive := f.ExecutingBlock()
				require.ErrorIs(t, inactive, ErrFinalityImport)
				gotOrigin, e := f.verifySelectedScopedWithdrawalResult(source.binding, 3, withdrawalRoot)
				require.ErrorIs(t, e, ErrFinalityImport)
				require.Empty(t, gotOrigin)
				assertUnchanged()
				w.clock.End(ctx)
				assertUnchanged()
			}
		})
	}
}

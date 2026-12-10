package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/state"
)

// qualExecutedRewriteWorld seals, in the native carrier fixture, a carrying
// header whose only execution result names E_b - the executed header with
// one byte of its chain identifier changed (same length, another hash, a
// field the account read does not compare) - and none names the origin E_a.
// The meta chain still authenticates the origin E_a. It returns the fixture,
// E_a and E_b.
func qualExecutedRewriteWorld(t *testing.T) (*qualNativeCarrierFixture, []byte, []byte) {
	t.Helper()
	f := newQualNativeCarrierFixture(t)
	executedA := bytes.Clone(f.w.Account.ExecutedHeader)
	s := &block.HeaderV3{}
	require.NoError(t, f.r.codec.marshaller.Unmarshal(s, executedA))
	require.NotEmpty(t, s.ChainID)
	s.ChainID = bytes.Clone(s.ChainID)
	s.ChainID[len(s.ChainID)-1] ^= 1
	executedB := f.encode(t, s)
	require.Len(t, executedB, len(executedA))
	require.Len(t, f.h.ExecutionResults, 1)
	require.Equal(t, f.hash(executedA), f.h.ExecutionResults[0].BaseExecutionResult.HeaderHash)
	base := *f.h.ExecutionResults[0].BaseExecutionResult
	base.HeaderHash = f.hash(executedB)
	named := *f.h.ExecutionResults[0]
	named.BaseExecutionResult = &base
	f.h.ExecutionResults = []*block.ExecutionResult{&named}
	f.reseal(t)
	return f, executedA, executedB
}

// Preserve the existing unit integrity oracle verbatim and observe its
// error identity independently of the read result.
type r24AccountReadIntegrityObservation struct {
	process.HeaderIntegrityVerifier
	rejection error
}

func (o *r24AccountReadIntegrityObservation) Verify(header data.HeaderHandler) error {
	err := o.HeaderIntegrityVerifier.Verify(header)
	if err != nil {
		o.rejection = err
	}
	return err
}

// DEFECTS item 48, the callers of the account read that have no origin count
// of their own: the canonical read of one item and its absence form. In the
// world above the read is REFUSED without a rewrite (the account read finds
// no result for the origin). At every decode call of the read, the reader's
// marshaller rewrites E_a into E_b in every buffer it has been handed; the
// read must still be refused at every position - an answer is a value read
// under the root of a block that is not the origin the caller authenticated.
func TestQualSP280AccountReadCallersUnderTheExecutedHeaderRewrite(t *testing.T) {
	for label, read := range map[string]func(f *qualNativeCarrierFixture, origin []byte) (interface{}, error){
		"the canonical read of an item": func(f *qualNativeCarrierFixture, origin []byte) (interface{}, error) {
			return f.reader.read(f.bHash, f.consumer, f.producer, origin, f.originKey, f.w, f.limit-f.budget)
		},
		"the shard-to-shard result carrier (has its own origin count)": func(f *qualNativeCarrierFixture, origin []byte) (interface{}, error) {
			raw, scr, err := f.r.readNativeSCR(f.reader, f.bHash, f.consumer, f.producer, origin, f.w, f.miniBlockRaw, f.scrRaw, f.carrierLimit())
			return []interface{}{raw, scr}, err
		},
		"the canonical read of an absent item": func(f *qualNativeCarrierFixture, origin []byte) (interface{}, error) {
			return "absent", f.reader.readAbsent(f.bHash, f.consumer, f.producer, origin, []byte("an item no state holds"), f.w, f.limit-f.budget)
		},
	} {
		qualSweepDecodeRewrites(t, label, true,
			func(t *testing.T, wrap func(marshal.Marshalizer) marshal.Marshalizer) qualDecodeRewriteWorld {
				f, executedA, executedB := qualExecutedRewriteWorld(t)
				origin := f.hash(executedA)
				f.reader.accounts.args.Marshaller = wrap(f.reader.accounts.args.Marshaller)
				f.r.codec.marshaller = wrap(f.r.codec.marshaller)
				integrity := &r24AccountReadIntegrityObservation{HeaderIntegrityVerifier: f.reader.integrity}
				f.reader.integrity = integrity
				return qualDecodeRewriteWorld{
					Read: func() (interface{}, error) {
						root, journal := qualSP224State(t, f.s)
						answer, err := read(f, origin)
						if integrity.rejection != nil {
							require.ErrorIs(t, err, integrity.rejection)
						} else {
							require.ErrorIs(t, err, ErrInvalidAccountWitness)
						}
						after, at := qualSP224State(t, f.s)
						require.Equal(t, root, after)
						require.Equal(t, journal, at)
						return answer, err
					},
					Rewrites: []qualDecodeRewrite{{Name: "the executed header into another of the same length", From: executedA, To: executedB}},
				}
			})
	}
}

// qualExecutedB is the executed header with the last byte of its chain
// identifier flipped: same length, another hash.
func qualExecutedB(t *testing.T, f *canonicalTestFixture) []byte {
	t.Helper()
	s := &block.HeaderV3{}
	require.NoError(t, f.reader.accounts.args.Marshaller.Unmarshal(s, f.w.Account.ExecutedHeader))
	require.NotEmpty(t, s.ChainID)
	s.ChainID = bytes.Clone(s.ChainID)
	s.ChainID[len(s.ChainID)-1] ^= 1
	b := f.encode(t, s)
	require.Len(t, b, len(f.w.Account.ExecutedHeader))
	return b
}

// The two other callers without an origin count of their own: the consent
// evidence (shard producer, metachain consumer) and the bootstrap intent
// (metachain producer, shard consumer). Same world shape: the authenticated
// carrying header names E_b once and the origin not at all.
func TestQualSP280ConsentAndBootstrapIntentUnderTheExecutedHeaderRewrite(t *testing.T) {
	qualSweepDecodeRewrites(t, "the consent evidence", true,
		func(t *testing.T, wrap func(marshal.Marshalizer) marshal.Marshalizer) qualDecodeRewriteWorld {
			f := newCanonicalTestFixture(t, 1, core.MetachainShardId)
			scope := qualConsentScope()
			scope.Address = bytes.Clone(qualContainmentAddress)
			account, err := f.s.GetExistingAccount(scope.Address)
			require.NoError(t, err)
			executed := &block.HeaderV3{}
			require.NoError(t, f.reader.accounts.args.Marshaller.Unmarshal(executed, f.w.Account.ExecutedHeader))
			epoch := executed.Epoch
			require.NoError(t, savePrivilegedConsent(f.s, scope.Address, scope.Token, scope.Program,
				encodeExperimentalConsent(scope, account.GetNonce(), epoch)))
			c, err := NewPrivilegedConsentCandidate(f.s, f.owner, scope.Domain, 32, 256, nil,
				func() uint32 { return epoch }, 10, qualConsentReferenceFixture())
			require.NoError(t, err)
			root, err := f.s.Commit()
			require.NoError(t, err)
			executedA := bytes.Clone(f.w.Account.ExecutedHeader)
			executedB := qualExecutedB(t, f)
			header := &block.HeaderV3{}
			require.NoError(t, f.reader.accounts.args.Marshaller.Unmarshal(header, f.w.Account.Header))
			header.ExecutionResults[0].BaseExecutionResult.RootHash = root
			header.ExecutionResults[0].BaseExecutionResult.HeaderHash = f.hash(executedB)
			f.w.Account.Header = f.encode(t, header)
			f.w.HeaderProof = f.proof(t, header, f.w.Account.Header)
			f.metas[0].ShardInfoProposal[0].HeaderHash = f.hash(f.w.Account.Header)
			main, err := f.s.GetTrie(root)
			require.NoError(t, err)
			eoaProof, _, err := main.GetProof(scope.Address)
			require.NoError(t, err)
			f.w.Account.AccountProof, _, err = main.GetProof(core.SystemAccountAddress)
			require.NoError(t, err)
			system, err := f.s.GetExistingAccount(core.SystemAccountAddress)
			require.NoError(t, err)
			f.w.Account.DataProof, _, err = system.(state.UserAccountHandler).DataTrie().(common.Trie).GetProof(
				privilegedConsentRecordKey(scope.Address, scope.Token, scope.Program))
			require.NoError(t, err)
			f.rechain(t)
			remaining, err := canonicalWitnessRemaining(f.w, f.limit)
			require.NoError(t, err)
			limit := f.limit - remaining
			for _, node := range eoaProof {
				limit += len(node)
			}
			origin := f.hash(executedA)
			f.reader.accounts.args.Marshaller = wrap(f.reader.accounts.args.Marshaller)
			return qualDecodeRewriteWorld{
				Read: func() (interface{}, error) {
					return "evidence accepted", c.readCanonicalEvidence(f.reader, f.bHash, core.MetachainShardId, 1, origin, scope, f.w, eoaProof, limit)
				},
				Rewrites: []qualDecodeRewrite{{Name: "the executed header into another of the same length", From: executedA, To: executedB}},
			}
		})
	qualSweepDecodeRewrites(t, "the bootstrap intent", true,
		func(t *testing.T, wrap func(marshal.Marshalizer) marshal.Marshalizer) qualDecodeRewriteWorld {
			_, body, _, _ := qualRecordBody()
			f, records, intentID := qualBootstrapIntentOutcomeFixture(t, qualRecordFrame(body, []byte("OPEN"), nil))
			executedA := bytes.Clone(f.w.Account.ExecutedHeader)
			s := &block.MetaBlockV3{}
			require.NoError(t, f.reader.accounts.args.Marshaller.Unmarshal(s, executedA))
			require.NotEmpty(t, s.ChainID)
			s.ChainID = bytes.Clone(s.ChainID)
			s.ChainID[len(s.ChainID)-1] ^= 1
			executedB := f.encode(t, s)
			require.Len(t, executedB, len(executedA))
			h, err := f.reader.header(f.w.Account.Header, f.producer)
			require.NoError(t, err)
			meta := h.(*block.MetaBlockV3)
			require.Len(t, meta.ExecutionResults, 1)
			require.Equal(t, f.hash(executedA), meta.ExecutionResults[0].ExecutionResult.BaseExecutionResult.HeaderHash)
			meta.ExecutionResults[0].ExecutionResult.BaseExecutionResult.HeaderHash = f.hash(executedB)
			f.w.Account.Header = f.encode(t, meta)
			f.metas[0] = meta
			f.rechain(t)
			origin := f.hash(executedA)
			f.reader.accounts.args.Marshaller = wrap(f.reader.accounts.args.Marshaller)
			records.marshaller = wrap(records.marshaller)
			return qualDecodeRewriteWorld{
				Read: func() (interface{}, error) {
					return f.reader.readBootstrapIntent(records, f.bHash, f.consumer, f.producer, origin, intentID, f.w, f.limit)
				},
				Rewrites: []qualDecodeRewrite{{Name: "the executed header into another of the same length", From: executedA, To: executedB}},
			}
		})
}

// The metachain SCR observation: it reads no account item, but checks the
// identity of the origin's execution result with a decode of its own; its
// answer rests on its origin count over the authenticated carrying header.
// Same world shape: the authenticated carrying header names E_b once and
// the origin not at all.
func TestQualSP280MetaSCRObservationUnderTheExecutedHeaderRewrite(t *testing.T) {
	qualSweepDecodeRewrites(t, "the metachain SCR observation", true,
		func(t *testing.T, wrap func(marshal.Marshalizer) marshal.Marshalizer) qualDecodeRewriteWorld {
			f, previous, original, mbRaw, scrRaw, limit := qualNativeMetaSCRFixture(t, nil)
			executedA := bytes.Clone(f.w.Account.ExecutedHeader)
			s := &block.MetaBlockV3{}
			require.NoError(t, f.reader.accounts.args.Marshaller.Unmarshal(s, executedA))
			require.NotEmpty(t, s.ChainID)
			s.ChainID = bytes.Clone(s.ChainID)
			s.ChainID[len(s.ChainID)-1] ^= 1
			executedB := f.encode(t, s)
			require.Len(t, executedB, len(executedA))
			h, err := f.reader.header(f.w.Account.Header, f.producer)
			require.NoError(t, err)
			meta := h.(*block.MetaBlockV3)
			require.Len(t, meta.ExecutionResults, 1)
			meta.ExecutionResults[0].ExecutionResult.BaseExecutionResult.HeaderHash = f.hash(executedB)
			f.w.Account.Header = f.encode(t, meta)
			f.metas[0] = meta
			f.rechain(t)
			origin := f.hash(executedA)
			f.reader.accounts.args.Marshaller = wrap(f.reader.accounts.args.Marshaller)
			return qualDecodeRewriteWorld{
				Read: func() (interface{}, error) {
					return f.reader.readNativeMetaSCRObservation(f.bHash, f.consumer, origin, previous, original, f.w, mbRaw, scrRaw, limit)
				},
				Rewrites: []qualDecodeRewrite{{Name: "the executed header into another of the same length", From: executedA, To: executedB}},
			}
		})
}

package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/state"
)

// DEFECTS item 44 (pinned as measurements in 022d0d194f and 3b7d7bb294: a
// stale consent accepted at 2 of 17 and 3 of 15 positions, a contract taken
// as a code-free account at 3 of 15). PrivilegedConsentCandidate.ReadEvidence
// authenticated the consent record through ResultAccountReader.Read and then
// decoded the caller's witness again: the two headers for the root at which
// the EOA is authenticated, and the executed header a third time for the
// epoch the consent's freshness is compared with - with no clone and no
// re-hash. It now owns the witness first and takes the root and the executed
// header from the one decode the read makes. In each of the three tests
// below every position is refused.
//
// The story: the stored consent was given at ANOTHER epoch than the executed
// header's - the reader's own rule refuses it ("epoch advancement requires
// new consent"); the control shows that. Then, at each decode call of one
// read in turn, a collaborator that is handed the slices (the reader's
// marshaller) rewrites the executed header, in place and at the same length,
// into the same header with the consent's epoch.
//
// ACCEPTED would be the stale consent taken as fresh on an epoch the
// authenticated header never carried; no position accepts.
func TestQualSP230ConsentEvidenceTakesTheEpochFromTheHeaderItAuthenticated(t *testing.T) {
	build := func(t *testing.T, stale bool) (func() error, *qualSP222RewritingMarshaller) {
		f := newCanonicalTestFixture(t, 1, core.MetachainShardId)
		scope := qualConsentScope()
		scope.Address = bytes.Clone(qualContainmentAddress)
		account, err := f.s.GetExistingAccount(scope.Address)
		require.NoError(t, err)
		executed := &block.HeaderV3{}
		require.NoError(t, f.reader.accounts.args.Marshaller.Unmarshal(executed, f.w.Account.ExecutedHeader))
		consentEpoch := executed.Epoch
		if stale {
			consentEpoch++
		}
		require.NoError(t, savePrivilegedConsent(f.s, scope.Address, scope.Token, scope.Program,
			encodeExperimentalConsent(scope, account.GetNonce(), consentEpoch)))
		c, err := NewPrivilegedConsentCandidate(f.s, f.owner, scope.Domain, 32, 256, nil,
			func() uint32 { return consentEpoch }, 10, qualConsentReferenceFixture())
		require.NoError(t, err)

		root, err := f.s.Commit()
		require.NoError(t, err)
		header := &block.HeaderV3{}
		require.NoError(t, f.reader.accounts.args.Marshaller.Unmarshal(header, f.w.Account.Header))
		header.ExecutionResults[0].BaseExecutionResult.RootHash = root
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
		origin := f.hash(f.w.Account.ExecutedHeader)

		// The executed header with the consent's epoch: same length.
		other := *executed
		other.Epoch = consentEpoch
		rewritten := f.encode(t, &other)
		require.Len(t, rewritten, len(f.w.Account.ExecutedHeader))
		rewriting := &qualSP222RewritingMarshaller{Marshalizer: f.reader.accounts.args.Marshaller,
			from: bytes.Clone(f.w.Account.ExecutedHeader), to: rewritten}
		f.reader.accounts.args.Marshaller = rewriting
		return func() error {
			return c.readCanonicalEvidence(f.reader, f.bHash, core.MetachainShardId, 1, origin, scope, f.w, eoaProof, limit)
		}, rewriting
	}

	// Control 1: a consent of the executed header's epoch is accepted.
	read, _ := build(t, false)
	require.NoError(t, read())

	// Control 2: a consent of another epoch is refused; the decode calls of
	// that read are counted.
	read, counting := build(t, true)
	counting.armed = true
	counting.from = []byte("never present in any buffer of this read")
	require.ErrorIs(t, read(), ErrPrivilegedConsent)
	total := counting.calls
	require.Greater(t, total, 2)

	refused, accepted := 0, 0
	var acceptedAt []int
	for at := 1; at <= total; at++ {
		read, rewriting := build(t, true)
		rewriting.armed, rewriting.at = true, at
		if err := read(); err != nil {
			refused++
			continue
		}
		require.NotZero(t, rewriting.rewrites, "position %d: accepted only after a rewrite", at)
		accepted++
		acceptedAt = append(acceptedAt, at)
	}
	t.Logf("SP2-30_CONSENT_INPLACE of %d decode calls of the refused read: %d refused, %d ACCEPTED a stale consent (positions %v)",
		total, refused, accepted, acceptedAt)
	require.Equal(t, total, refused+accepted)
	require.Zero(t, accepted, "no acceptance on content the authenticated headers do not carry (positions %v)", acceptedAt)
}

// The same story with the WEAKER collaborator (the reader does not clone, so
// a party that is never handed the slices can still write the caller's): the
// reader's hasher, at each of its calls of one read in turn, rewrites the
// CALLER's executed header in place into the header with the consent's epoch.
func TestQualSP230ConsentEvidenceOwnsItsWitnessBeforeTheRead(t *testing.T) {
	build := func(t *testing.T) (func() error, *qualSP222RewritingHasher, func()) {
		f, c, scope, eoaProof, limit, consentEpoch := qualSP230HConsentStory(t, true, false)
		executed := &block.HeaderV3{}
		require.NoError(t, f.reader.accounts.args.Marshaller.Unmarshal(executed, f.w.Account.ExecutedHeader))
		executed.Epoch = consentEpoch
		rewritten := f.encode(t, executed)
		require.Len(t, rewritten, len(f.w.Account.ExecutedHeader))
		origin := f.hash(f.w.Account.ExecutedHeader)
		hasher := &qualSP222RewritingHasher{Hasher: f.reader.accounts.args.Hasher}
		f.reader.accounts.args.Hasher = hasher
		rewrite := func() { copy(f.w.Account.ExecutedHeader, rewritten) }
		return func() error {
			return c.readCanonicalEvidence(f.reader, f.bHash, core.MetachainShardId, 1, origin, scope, f.w, eoaProof, limit)
		}, hasher, rewrite
	}
	read, counting, _ := build(t)
	require.ErrorIs(t, read(), ErrPrivilegedConsent)
	total := counting.calls
	require.Greater(t, total, 2)
	refused, accepted := 0, 0
	var acceptedAt []int
	for at := 1; at <= total; at++ {
		read, hasher, rewrite := build(t)
		hasher.at, hasher.rewrite = at, rewrite
		if err := read(); err != nil {
			refused++
			continue
		}
		accepted++
		acceptedAt = append(acceptedAt, at)
	}
	t.Logf("SP2-30_CONSENT_INPLACE_HASHER of %d hasher calls of the refused read: %d refused, %d ACCEPTED a stale consent (positions %v)",
		total, refused, accepted, acceptedAt)
	require.Equal(t, total, refused+accepted)
	require.Zero(t, accepted, "no acceptance on content the authenticated headers do not carry (positions %v)", acceptedAt)
}

// The root variant: at the root the authenticated header carries, the
// consenting address holds CODE - the reader refuses a contract. The EOA
// proof supplied is of the EARLIER root, at which the address had no code;
// against the authenticated root it does not verify (control: refused). The
// reader's marshaller rewrites the header's root into the earlier one, in
// place, at each decode call in turn. ACCEPTED = an address that is a
// contract in the authenticated state taken as a code-free account.
func TestQualSP230ConsentEvidenceTakesTheRootFromTheHeaderItAuthenticated(t *testing.T) {
	build := func(t *testing.T) (func() error, *qualSP222RewritingMarshaller) {
		f, c, scope, eoaProof, limit, _ := qualSP230HConsentStory(t, false, true)
		origin := f.hash(f.w.Account.ExecutedHeader)
		header := &block.HeaderV3{}
		require.NoError(t, f.reader.accounts.args.Marshaller.Unmarshal(header, f.w.Account.Header))
		rewriting := &qualSP222RewritingMarshaller{Marshalizer: f.reader.accounts.args.Marshaller,
			from: bytes.Clone(header.ExecutionResults[0].BaseExecutionResult.RootHash), to: bytes.Clone(qualSP230HEarlierRoot)}
		require.Len(t, rewriting.to, len(rewriting.from))
		require.NotEqual(t, rewriting.from, rewriting.to)
		f.reader.accounts.args.Marshaller = rewriting
		return func() error {
			return c.readCanonicalEvidence(f.reader, f.bHash, core.MetachainShardId, 1, origin, scope, f.w, eoaProof, limit)
		}, rewriting
	}
	read, counting := build(t)
	counting.armed = true
	counting.from = []byte("never present in any buffer of this read")
	require.Error(t, read())
	total := counting.calls
	require.Greater(t, total, 2)
	refused, accepted := 0, 0
	var acceptedAt []int
	for at := 1; at <= total; at++ {
		read, rewriting := build(t)
		rewriting.armed, rewriting.at = true, at
		if err := read(); err != nil {
			refused++
			continue
		}
		require.NotZero(t, rewriting.rewrites, "position %d", at)
		accepted++
		acceptedAt = append(acceptedAt, at)
	}
	t.Logf("SP2-30_CONSENT_INPLACE_ROOT of %d decode calls of the refused read: %d refused, %d ACCEPTED a contract as a code-free account (positions %v)",
		total, refused, accepted, acceptedAt)
	require.Equal(t, total, refused+accepted)
	require.Zero(t, accepted, "no acceptance on content the authenticated headers do not carry (positions %v)", acceptedAt)
}

// qualSP230HEarlierRoot is the root before the address received code, set by
// the last story built with withCode.
var qualSP230HEarlierRoot []byte

// qualSP230HConsentStory builds the canonical consent fixture: a consent of
// the executed header's epoch (or, stale, of the next one); with withCode the
// address receives code after the EOA proof was taken, and the header carries
// the later root.
func qualSP230HConsentStory(t *testing.T, stale, withCode bool) (*canonicalTestFixture, *PrivilegedConsentCandidate, PrivilegedConsentScope, [][]byte, int, uint32) {
	f := newCanonicalTestFixture(t, 1, core.MetachainShardId)
	scope := qualConsentScope()
	scope.Address = bytes.Clone(qualContainmentAddress)
	account, err := f.s.GetExistingAccount(scope.Address)
	require.NoError(t, err)
	executed := &block.HeaderV3{}
	require.NoError(t, f.reader.accounts.args.Marshaller.Unmarshal(executed, f.w.Account.ExecutedHeader))
	consentEpoch := executed.Epoch
	if stale {
		consentEpoch++
	}
	require.NoError(t, savePrivilegedConsent(f.s, scope.Address, scope.Token, scope.Program,
		encodeExperimentalConsent(scope, account.GetNonce(), consentEpoch)))
	c, err := NewPrivilegedConsentCandidate(f.s, f.owner, scope.Domain, 32, 256, nil,
		func() uint32 { return consentEpoch }, 10, qualConsentReferenceFixture())
	require.NoError(t, err)
	root, err := f.s.Commit()
	require.NoError(t, err)
	main, err := f.s.GetTrie(root)
	require.NoError(t, err)
	eoaProof, _, err := main.GetProof(scope.Address)
	require.NoError(t, err)
	if withCode {
		qualSP230HEarlierRoot = bytes.Clone(root)
		account, err = f.s.GetExistingAccount(scope.Address)
		require.NoError(t, err)
		account.(state.UserAccountHandler).SetCode([]byte("fixture contract code"))
		require.NoError(t, f.s.SaveAccount(account))
		root, err = f.s.Commit()
		require.NoError(t, err)
		main, err = f.s.GetTrie(root)
		require.NoError(t, err)
	}
	header := &block.HeaderV3{}
	require.NoError(t, f.reader.accounts.args.Marshaller.Unmarshal(header, f.w.Account.Header))
	header.ExecutionResults[0].BaseExecutionResult.RootHash = root
	f.w.Account.Header = f.encode(t, header)
	f.w.HeaderProof = f.proof(t, header, f.w.Account.Header)
	f.metas[0].ShardInfoProposal[0].HeaderHash = f.hash(f.w.Account.Header)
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
	return f, c, scope, eoaProof, limit, consentEpoch
}

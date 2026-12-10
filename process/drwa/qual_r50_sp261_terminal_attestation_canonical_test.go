package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/testscommon"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Native producing store/attestation item + actual R1 context, native
// result root/account/trie reader. This uses the pre-existing TEST ONLY
// finality oracle for consensus proof/signing-set premises. It is not
// deployment, real signatures, transport or runtime admission evidence.
func TestQualR50SP261TerminalR1ItemNative(t *testing.T) {
	for _, shard := range []uint32{1, core.MetachainShardId} {
		store, roots, effects, recovery, h := qualR50LocalTerminalFixture(t, syntheticPreserveAndClose, shard, "")
		c := roots.codec
		h.binding.Action = c.hasher.Compute("TEST ONLY exact retirement GAS")
		local, e := readLocalTerminalRecords(roots, effects, recovery, h, shard)
		require.NoError(t, e)
		m, e := nativeTerminalAttestationMaterial(roots, effects, recovery, h, shard)
		require.NoError(t, e)
		key, e := terminalAttestationItemKey(c, h.binding, shard)
		require.NoError(t, e)
		source := &qualR50TerminalAttestationOwner{head: h, expectedKey: key, expectedBody: m.body}
		clock := qualHeaderTimeOwner(t)
		ctx := qualGovernedContext(t, clock, shard, 105)
		owner, e := NewRollbackContainment(store)
		require.NoError(t, e)
		require.NoError(t, owner.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
			return nil, stageOwnedTerminalAttestation(op, roots, effects, recovery, qualClockSource(clock, store), ctx, source, h.binding.Token, []byte("TEST ONLY original attestation authority"))
		}))
		rr, _, e := owner.Commit()
		require.NoError(t, e)
		require.Len(t, rr, 1)
		root := rr[0]
		f := newCanonicalTestFixture(t, shard, core.MetachainShardId)
		origin := f.hash(f.w.Account.ExecutedHeader)
		// Same ordinary fixture construction as F3's canonical result reader,
		// but the actual root of the native attestation-producing journal.
		if shard == core.MetachainShardId {
			header := &block.MetaBlockV3{}
			require.NoError(t, c.marshaller.Unmarshal(header, f.w.Account.Header))
			header.ExecutionResults[0].ExecutionResult.BaseExecutionResult.RootHash = bytes.Clone(root)
			f.metas[0] = header
			f.w.Account.Header = f.encode(t, header)
		} else {
			header := &block.HeaderV3{}
			require.NoError(t, c.marshaller.Unmarshal(header, f.w.Account.Header))
			header.ExecutionResults[0].BaseExecutionResult.RootHash = bytes.Clone(root)
			f.w.Account.Header = f.encode(t, header)
			f.w.HeaderProof = f.proof(t, header, f.w.Account.Header)
			f.metas[0].ShardInfoProposal[0].HeaderHash = f.hash(f.w.Account.Header)
		}
		f.w.Account, e = f.reader.accounts.BuildNativeWitness(store, f.hash(f.w.Account.Header), shard, core.SystemAccountAddress, key, f.w.Account, 1<<20)
		require.NoError(t, e)
		f.rechain(t)
		_, protected := qualProtectedFixture(t, false)
		window := &metaLinkWindow{state: protected, entries: qualF3MetaLinkEntries(t), hashBytes: c.hasher.Size()}
		if shard == core.MetachainShardId {
			s := &block.MetaBlockV3{}
			require.NoError(t, c.marshaller.Unmarshal(s, f.w.Account.ExecutedHeader))
			require.NoError(t, window.recordPredecessor(&block.MetaBlockV3{Nonce: s.Nonce + 1, PrevHash: origin}))
		}
		for i, b := range f.metas {
			require.NoError(t, window.recordPredecessor(&block.MetaBlockV3{Nonce: b.Nonce + 1, PrevHash: f.hash(f.w.MetaHeaders[i])}))
		}
		oracle := &qualF3ProofReadiness{canonicalTestProofVerifier: f.oracle}
		f.reader.proofs = oracle
		codec, e := newRegistrationRecords(protected.accounts, c.marshaller, c.hasher, c.maxBytes)
		require.NoError(t, e)
		blockSource := &sp223Block{hash: f.bHash, header: f.w.Consumer, epoch: 4}
		host, e := NewConvergenceHost(ArgsConvergenceHost{Accounts: protected.accounts, Records: codec, Reader: f.reader,
			Block: blockSource, Limits: sp223Ample(), EvidenceBytes: 1 << 20})
		require.NoError(t, e)
		host.link = &canonicalR1Inputs{window: window, shards: 3, sizes: &testscommon.FieldsSizeCheckerMock{}}
		adapter := &terminalR1ItemReader{host: host}
		evidence := sp223Evidence(t, f.w)
		got, e := readVerifiedTerminalAttestation(roots, adapter, h, shard, evidence, local)
		require.NoError(t, e)
		require.Equal(t, root, got.stateRoot)
		require.Equal(t, origin, got.blockHash)
		require.Equal(t, m.hash, got.attestationHash)
		require.Equal(t, local.supplyRecord, got.supplyRecord)
		require.Equal(t, local.positionRecord, got.positionRecord)
		require.True(t, terminalShardMatches(h, got, shard))
		require.False(t, adapter.IsInterfaceNil())
		var noAdapter *terminalR1ItemReader
		require.True(t, noAdapter.IsInterfaceNil())
		_, e = adapter.ReadVerifiedTerminalAttestationItem(shard, key, nil)
		require.Error(t, e)
		currentHash := blockSource.hash
		blockSource.hash = nil
		_, e = adapter.ReadVerifiedTerminalAttestationItem(shard, key, evidence)
		require.Error(t, e)
		blockSource.hash = currentHash
		link := host.link
		host.link = nil
		_, e = adapter.ReadVerifiedTerminalAttestationItem(shard, key, evidence)
		require.Error(t, e)
		host.link = link
		oracle.ready = errors.New("TEST ONLY current native signing set unavailable")
		_, e = adapter.ReadVerifiedTerminalAttestationItem(shard, key, evidence)
		require.Error(t, e)
		oracle.ready = nil
	}
}

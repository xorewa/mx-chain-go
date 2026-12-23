package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// This is the existing three-shard in-process world with its explicitly
// labelled native-proof oracle. All accepted evidence is constructed after
// the producing stores settle; no serialized transaction sample is emitted.
func qualF3R1NativeHost(t *testing.T, store state.AccountsAdapter, reader *canonicalResultReader, limits RegistrationResourceLimits, shards uint32) (*ConvergenceHost, *FinalityImport) {
	t.Helper()
	args := reader.accounts.args
	oracle := &qualF3ProofReadiness{canonicalTestProofVerifier: &canonicalTestProofVerifier{}}
	// SYNTHETIC TEST-ONLY: the canonical fixture's S is epoch 3/round 21;
	// its B and M are later. The linked reader uses the same activation
	// boundary that the production factory supplies.
	activation := func(epoch uint32, round uint64) error {
		if epoch < 3 || round < 21 {
			return ErrInvalidAccountWitness
		}
		return nil
	}
	owner, err := NewFinalityImport(ArgsFinalityImport{Accounts: store, Marshaller: args.Marshaller, Hasher: args.Hasher,
		SelfShardID: core.MetachainShardId, Source: &sp222Source{}, Validator: reader.validator, Proofs: oracle,
		Integrity: reader.integrity, Exclusions: reader.exclusions, Activation: activation,
		MaxRecordBytes: 4096, MetaLinkEntries: qualF3MetaLinkEntries(t)})
	require.NoError(t, err)
	host, err := NewNativeConvergenceHost(ArgsNativeConvergenceHost{Accounts: store, Marshaller: args.Marshaller, Hasher: args.Hasher,
		EnableEpochsHandler: args.EnableEpochsHandler, MaxTrieLevelInMemory: args.MaxTrieLevelInMemory, Validator: reader.validator,
		Proofs: oracle, Integrity: reader.integrity, Exclusions: reader.exclusions, Activation: activation,
		RequireR1Activation: true, Block: owner, Limits: limits,
		RecordBytes: 4096, EvidenceBytes: 1 << 20, MetaLinkShards: shards,
		MetaLinkSizes: &testscommon.FieldsSizeCheckerMock{IsProofSizeValidCalled: func(p data.HeaderProofHandler) bool { return len(p.GetAggregatedSignature()) != 0 }}})
	require.NoError(t, err)
	require.NotNil(t, host.link)
	require.Same(t, owner.metaLink, host.link.window)
	return host, owner
}

// The finality owner writes the rooted predecessor at every successive
// consuming block. A single metachain history covers the finalized results
// from all three stores before the client assembles any acknowledgement.
func qualF3R1SettleAll(t *testing.T, owner *FinalityImport, shards []*sp232Shard) *block.MetaBlockV3 {
	t.Helper()
	_, err := owner.args.Accounts.Commit()
	require.NoError(t, err)
	var prev *block.MetaBlockV3
	var prevHash []byte
	for _, s := range shards {
		f := s.f
		if prev != nil {
			f.metas[0].Nonce = prev.Nonce + 1
			f.metas[0].Round = prev.Round + 1
			f.metas[0].PrevHash = bytes.Clone(prevHash)
			f.metas[0].PrevRandSeed = bytes.Clone(prev.RandSeed)
		}
		f.rechain(t)
		for i, m := range f.metas {
			hash := f.hash(f.w.MetaHeaders[i])
			if prev != nil {
				require.NoError(t, owner.BeginBlock(m, hash))
				owner.EndBlock(true)
				_, err := owner.args.Accounts.Commit()
				require.NoError(t, err)
			}
			prev, prevHash = m, hash
		}
	}
	b := &block.MetaBlockV3{Nonce: prev.Nonce + 1, Round: prev.Round + 1, Epoch: prev.Epoch, ChainID: bytes.Clone(prev.ChainID),
		PrevHash: bytes.Clone(prevHash), PrevRandSeed: bytes.Clone(prev.RandSeed)}
	raw, err := owner.args.Marshaller.Marshal(b)
	require.NoError(t, err)
	require.NoError(t, owner.BeginBlock(b, owner.args.Hasher.Compute(string(raw))))
	return b
}

func TestQualF3R1ThreeShardAdminAcknowledgements(t *testing.T) {
	w := sp232New(t)
	host, owner := qualF3R1NativeHost(t, w.accounts, w.meta.reader, w.limits, uint32(len(w.shards)))
	w.meta.host = host
	w.build()
	id, transfers := w.open(w.limited())
	for i, shard := range w.shards {
		_, err := shard.deliver(transfers[i])
		require.NoError(t, err)
		shard.settle()
	}
	b := qualF3R1SettleAll(t, owner, w.shards)
	hash, raw, epoch, err := owner.ExecutingBlock()
	require.NoError(t, err)
	w.meta.block.hash, w.meta.block.header = hash, raw
	require.Equal(t, b.Epoch, epoch)

	// The client obtains witnesses from already-final items before submitting
	// any acknowledgement. The node obtains its own B from the owner.
	evidence := make([][]byte, len(w.shards))
	for i, shard := range w.shards {
		evidence[i] = sp223Evidence(t, shard.witness(w.appliedKey(id, uint32(i))))
	}
	for i := range w.shards {
		progress, err := w.effects.Acknowledge(id, uint32(i), evidence[i], 35)
		require.NoError(t, err)
		require.True(t, progress.Applied)
		require.Equal(t, i == len(w.shards)-1, progress.Closed)
	}
	effect, err := w.effects.Read(id)
	require.NoError(t, err)
	require.Nil(t, effect)
	funding := w.fundingState(id)
	require.Equal(t, CarrierTerminal, funding.Phase)
	require.Equal(t, byte(7), funding.Outcomes[0])
	for _, shard := range w.shards {
		require.Equal(t, sp232TokenItem(true), shard.value(core.SystemAccountAddress, append([]byte(adminTokenKeyPrefix), sp232Token...)))
	}
	owner.EndBlock(true)
	_, err = w.accounts.Commit()
	require.NoError(t, err)
}

// Activation uses the existing joined world's real processor and state. The
// three bootstrap phase acknowledgements are made through the installed R1
// reader. The native proof oracle is the same labelled component fixture as
// the admin-ack test, not a localnet validator or cryptographic qualification.
func TestQualF3R1JoinedActivation(t *testing.T) {
	var owner *FinalityImport
	j := sp238JoinedOf(t, &sp238Joined{beforePresent: func(c *sp238Chain) {
		host, finality := qualF3R1NativeHost(t, c.accounts, c.meta.reader, c.limits, uint32(len(c.shards)))
		owner = finality
		host.args.Owners = c.meta.host.args.Owners
		*c.meta.host = *host
		qualF3R1SettleAll(t, owner, c.shards)
	}})
	require.NotNil(t, owner)
	// The phase is prepared with precisely the state the activation entry uses.
	phase := qualA38Split(j.e.value(j.e.phaseKey))
	require.Equal(t, []byte{7}, phase[2])
	code, err := j.e.r.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	fields := qualA38Split(j.e.value(append([]byte(registrationActivationPrefix), j.e.token...)))
	require.Len(t, fields, 4)
	require.Equal(t, "Active", string(fields[2]))
	phase = qualA38Split(j.e.value(j.e.phaseKey))
	require.Equal(t, "COMPLETE", string(phase[1]))
	require.Equal(t, phase[4], fields[3])
	require.Equal(t, qualRecordFrame(j.e.token, qualA38U64(1), []byte("SETUP")), j.e.value(append([]byte(lifecycleRecordPrefix), qualRecordFrame(j.e.token)...)))
	owner.EndBlock(true)
}

func TestQualF3R1OwnerAndConsumerBoundaries(t *testing.T) {
	w := sp232New(t)
	host, owner := qualF3R1NativeHost(t, w.accounts, w.meta.reader, w.limits, uint32(len(w.shards)))
	invalid := owner.args
	invalid.SelfShardID = 0
	_, err := NewFinalityImport(invalid)
	require.ErrorIs(t, err, ErrFinalityImport)
	b := &block.MetaBlockV3{Nonce: 1, PrevHash: owner.args.Hasher.Compute("unit predecessor")}
	raw, err := owner.args.Marshaller.Marshal(b)
	require.NoError(t, err)
	hash := owner.args.Hasher.Compute(string(raw))
	require.NoError(t, owner.BeginBlock(b, hash))
	owner.EndBlock(true)
	root, err := w.accounts.Commit()
	require.NoError(t, err)
	require.ErrorIs(t, owner.BeginBlock(b, hash), errMetaLinkWindow)
	actual, err := w.accounts.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, actual)
	require.Zero(t, w.accounts.JournalLen())
	_, _, _, err = owner.ExecutingBlock()
	require.ErrorIs(t, err, ErrFinalityImport)
	args := w.meta.reader.accounts.args
	bad := ArgsNativeConvergenceHost{Accounts: w.accounts, Marshaller: args.Marshaller, Hasher: args.Hasher,
		EnableEpochsHandler: args.EnableEpochsHandler, MaxTrieLevelInMemory: args.MaxTrieLevelInMemory,
		Validator: owner.args.Validator, Proofs: owner.args.Proofs, Integrity: owner.args.Integrity,
		Exclusions: owner.args.Exclusions, Block: owner, Limits: w.limits, RecordBytes: 4096, EvidenceBytes: 1 << 20,
		MetaLinkShards: host.link.shards}
	_, err = NewNativeConvergenceHost(bad)
	require.Error(t, err, "missing native size checker")
	bad.MetaLinkSizes = host.link.sizes
	bad.Block = w.meta.block
	_, err = NewNativeConvergenceHost(bad)
	require.Error(t, err, "no rooted owner")
}

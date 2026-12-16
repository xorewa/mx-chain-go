package drwa

import (
	"bytes"
	"encoding/binary"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	"github.com/multiversx/mx-chain-go/common/holders"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// The source writes the same final member and marker keys as registrySettlement;
// S, H, M and B are deliberately separate native headers. Synthetic proofs
// exercise the installed canonical reader without claiming a live outcome.
func TestQualX71RegistryReceivingCreditsOnlyCanonicalFinalMember(t *testing.T) {
	const shard = uint32(1)
	f := newCanonicalTestFixture(t, shard, core.MetachainShardId)
	token := []byte(sp238Token)
	codec, err := newRegistrationRecords(f.s, f.reader.accounts.args.Marshaller, f.reader.accounts.args.Hasher, 4096)
	require.NoError(t, err)
	records := &pendingFinalRecords{codec: codec}
	memberKey, err := records.key("final", registryFinalKey(token))
	require.NoError(t, err)
	body := binary.BigEndian.AppendUint64(nil, 0)
	body = binary.BigEndian.AppendUint64(body, 17)
	body = append(body, f.hash([]byte("native metachain delta reference"))...)
	body = append(body, f.hash([]byte("native delta SCR"))...)
	member, err := records.encode(pendingFinalCandidate{key: registryFinalKey(token), body: body,
		origin: f.hash([]byte("original shard delivery"))})
	require.NoError(t, err)
	qualRecordPut(t, f.s.qualNativeStore, memberKey, member)
	qualRecordPut(t, f.s.qualNativeStore, shardMemberKey(token), []byte{1})
	root, err := f.s.Commit()
	require.NoError(t, err)
	s := &block.HeaderV3{}
	require.NoError(t, s.Unmarshal(f.w.Account.ExecutedHeader))
	s.Epoch = 9
	f.w.Account.ExecutedHeader = f.encode(t, s)
	sourceHash := f.hash(f.w.Account.ExecutedHeader)
	h := &block.HeaderV3{}
	require.NoError(t, h.Unmarshal(f.w.Account.Header))
	h.Epoch = 10
	h.ExecutionResults[0].BaseExecutionResult.HeaderHash = sourceHash
	h.ExecutionResults[0].BaseExecutionResult.HeaderEpoch = 9
	h.ExecutionResults[0].BaseExecutionResult.RootHash = root
	f.w.Account.Header = f.encode(t, h)
	f.w.HeaderProof = f.proof(t, h, f.w.Account.Header)
	f.metas[0].ShardInfo[0].HeaderHash = sourceHash
	f.metas[0].ShardInfo[0].Epoch = 9
	f.metas[0].ShardInfoProposal[0].HeaderHash = f.hash(f.w.Account.Header)
	f.metas[0].ShardInfoProposal[0].Epoch = 10
	for _, meta := range f.metas {
		meta.Epoch = 10
	}
	f.rechain(t)
	witness := func(key []byte) []byte {
		t.Helper()
		x := cloneCanonicalResultWitness(f.w)
		x.Account, err = f.reader.accounts.BuildNativeWitness(f.s, f.hash(f.w.Account.Header), shard,
			core.SystemAccountAddress, key, f.w.Account, 1<<20)
		require.NoError(t, err)
		return sp223Evidence(t, x)
	}
	memberProof, markerProof := witness(memberKey), witness(shardMemberKey(token))

	w := sp238New(t, 3)
	w.register(sp238Token, true)
	w.block.hash, w.block.header, w.block.epoch = f.bHash, f.w.Consumer, 10
	metaCodec, err := newRegistrationRecords(w.store, f.reader.accounts.args.Marshaller, w.hasher, 4096)
	require.NoError(t, err)
	host, err := NewConvergenceHost(ArgsConvergenceHost{Accounts: w.store, Records: metaCodec, Reader: f.reader,
		Block: w.block, Limits: w.limits, EvidenceBytes: 1 << 20})
	require.NoError(t, err)
	args := w.owner.args
	missing := args
	missing.CanonicalRequired = true
	_, err = NewRegistrationEffectsOwner(missing)
	require.ErrorIs(t, err, ErrRegistrationEffects)
	args.Evidence = host
	missing.Evidence = host
	unlinked, err := NewRegistrationEffectsOwner(missing)
	require.NoError(t, err, "a factory fixture may construct its owner before the native link is available")
	_, err = unlinked.CreditCanonicalRegistryDelta(token, shard, memberProof, markerProof, sp279Delta.Completion)
	require.ErrorIs(t, err, ErrRegistrationEffects, "without the native link no ACK bit can be written")
	// The positive first consumer uses the activation-enforcing R1 link
	// installed by the production factory, not the legacy fixture reader.
	host.link = x71ActivationLinkedHost(t, f).link
	host.link.shards = w.shards
	f.reader.activation = func(uint32, uint64) error { return nil }
	args.CanonicalRequired = true
	owner, err := NewRegistrationEffectsOwner(args)
	require.NoError(t, err)
	callback := sp279Callback(sp238Token, 0, shard, sp279Delta.Success+sp279Delta.Completion)
	_, result, err := owner.Acknowledge(callback)
	require.NoError(t, err)
	require.False(t, result.Applied, "callback only triggers canonical receiving")
	state, err := w.funding.Read(RegistryDeltaCarrierClass, registryDeltaEffect(token, 0))
	require.NoError(t, err)
	require.False(t, state.HasOutcome(shard))
	beforeActivation, err := w.store.RootHash()
	require.NoError(t, err)
	beforeActivationJournal := w.store.JournalLen()
	f.reader.activation = nil
	_, err = owner.CreditCanonicalRegistryDelta(token, shard, memberProof, markerProof, sp279Delta.Completion)
	require.ErrorIs(t, err, ErrInvalidAccountWitness, "the linked first consumer requires its native activation supplier")
	afterActivation, err := w.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, beforeActivation, afterActivation)
	require.Equal(t, beforeActivationJournal, w.store.JournalLen())
	f.reader.activation = func(uint32, uint64) error { return nil }
	for name, proofs := range map[string][2][]byte{
		"member item changed": {append(bytes.Clone(memberProof[:len(memberProof)-1]), memberProof[len(memberProof)-1]^1), markerProof},
		"marker item changed": {memberProof, append(bytes.Clone(markerProof[:len(markerProof)-1]), markerProof[len(markerProof)-1]^1)},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := owner.CreditCanonicalRegistryDelta(token, shard, proofs[0], proofs[1], sp279Delta.Completion)
			require.Error(t, err)
			state, err := w.funding.Read(RegistryDeltaCarrierClass, registryDeltaEffect(token, 0))
			require.NoError(t, err)
			require.False(t, state.HasOutcome(shard))
		})
	}
	originalB := bytes.Clone(w.block.hash)
	w.block.hash = f.hash([]byte("unrelated consuming B"))
	_, err = owner.CreditCanonicalRegistryDelta(token, shard, memberProof, markerProof, sp279Delta.Completion)
	require.Error(t, err, "the same source proof is not valid under another B")
	w.block.hash = originalB

	result, err = owner.CreditCanonicalRegistryDelta(token, shard, markerProof, memberProof, sp279Delta.Completion)
	require.Error(t, err, "swapped source items cannot supply membership")
	require.False(t, result.Applied)
	_, err = owner.CreditCanonicalRegistryDelta(token, shard, memberProof, markerProof, sp279Delta.Completion-1)
	require.ErrorIs(t, err, ErrCarrierUnderfunded)
	_, err = owner.CreditCanonicalRegistryDelta(token, shard, nil, markerProof, sp279Delta.Completion)
	require.ErrorIs(t, err, ErrRegistrationEffects)
	_, err = owner.CreditCanonicalRegistryDelta(token, 3, memberProof, markerProof, sp279Delta.Completion)
	require.ErrorIs(t, err, ErrRegistrationEffects)
	_, err = owner.CreditCanonicalRegistryDelta([]byte("UNKNOWN-abcdef"), shard, memberProof, markerProof, sp279Delta.Completion)
	require.ErrorIs(t, err, ErrRegistrationEffects)
	_, err = owner.CreditCanonicalRegistryDelta(token, shard, bytes.Repeat([]byte{1}, host.args.EvidenceBytes+1), markerProof, sp279Delta.Completion)
	require.ErrorIs(t, err, ErrRegistrationEffects)
	driver := &RegistrationDrivers{args: ArgsRegistrationDrivers{Members: owner}}
	call := &vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{CallType: vmData.DirectCall,
		CallValue: big.NewInt(0), Arguments: [][]byte{token, binary.BigEndian.AppendUint32(nil, shard), memberProof, markerProof}},
		RecipientAddr: bytes.Clone(core.ESDTSCAddress), Function: RegistryDeltaRedriveFunctionName}
	call.Arguments[2] = markerProof
	output, _, err := driver.Drive(call, sp279Delta.Completion)
	require.ErrorIs(t, err, ErrRegistrationDriver, "the installed direct route must refuse a mismatched member proof")
	require.Nil(t, output)
	call.Arguments[2] = memberProof
	output, remaining, err := driver.Drive(call, sp279Delta.Completion)
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, output.ReturnCode)
	require.Zero(t, remaining)
	state, err = w.funding.Read(RegistryDeltaCarrierClass, registryDeltaEffect(token, 0))
	require.NoError(t, err)
	require.True(t, state.HasOutcome(shard))
	before, err := w.store.RootHash()
	require.NoError(t, err)
	result, err = owner.CreditCanonicalRegistryDelta(token, shard, memberProof, markerProof, sp279Delta.Completion)
	require.NoError(t, err)
	require.False(t, result.Applied)
	after, err := w.store.RootHash()
	require.NoError(t, err)
	require.True(t, bytes.Equal(before, after), "exact replay cannot add a second credit")
	// Reconstruct the receiving owner, linked reader, funding owner and first
	// consumer from the committed trie; no pre-restart driver is used again.
	preCredit, credited := bytes.Clone(beforeActivation), bytes.Clone(after)
	rebuild := func() (*RegistrationEffectsOwner, *RegistrationDrivers) {
		w.block = &sp223Block{hash: bytes.Clone(f.bHash), header: bytes.Clone(f.w.Consumer), epoch: 10}
		w.sp279World.restart()
		w.build238()
		template := x71ActivationLinkedHost(t, f)
		freshAccounts, e := NewResultAccountReader(f.reader.accounts.args)
		require.NoError(t, e)
		freshReader, e := newCanonicalResultReader(freshAccounts, f.reader.validator, f.reader.proofs,
			f.reader.integrity, f.reader.exclusions)
		require.NoError(t, e)
		require.NotSame(t, f.reader, freshReader)
		freshReader.activation = func(uint32, uint64) error { return nil }
		freshCodec, e := newRegistrationRecords(w.store, f.reader.accounts.args.Marshaller, w.hasher, 4096)
		require.NoError(t, e)
		freshHost, e := NewConvergenceHost(ArgsConvergenceHost{Accounts: w.store, Records: freshCodec,
			Reader: freshReader, Block: w.block, Limits: w.limits, EvidenceBytes: 1 << 20})
		require.NoError(t, e)
		require.NotSame(t, host, freshHost)
		freshHost.link = template.link
		freshHost.link.shards = w.shards
		freshArgs := w.owner.args
		freshArgs.Evidence, freshArgs.CanonicalRequired = freshHost, true
		freshOwner, e := NewRegistrationEffectsOwner(freshArgs)
		require.NoError(t, e)
		return freshOwner, &RegistrationDrivers{args: ArgsRegistrationDrivers{Members: freshOwner}}
	}
	freshOwner, freshDriver := rebuild()
	require.NotSame(t, owner, freshOwner)
	require.NotSame(t, driver, freshDriver)
	require.Equal(t, credited, w.sp279World.root())
	output, remaining, err = freshDriver.Drive(call, sp279Delta.Completion)
	require.NoError(t, err, "the rebuilt first consumer accepts canonical replay")
	require.Equal(t, vmcommon.Ok, output.ReturnCode)
	require.Equal(t, sp279Delta.Completion, remaining, "idempotent replay consumes no completion gas")
	require.Equal(t, credited, w.sp279World.root(), "cold replay cannot credit twice")
	require.NoError(t, w.store.RecreateTrie(holders.NewDefaultRootHashesHolder(preCredit)))
	require.Equal(t, preCredit, w.sp279World.root(), "reorg removes the old credit")
	freshOwner, freshDriver = rebuild()
	output, remaining, err = freshDriver.Drive(call, sp279Delta.Completion)
	require.NoError(t, err, "fresh consumer re-credits the canonical successor")
	require.Equal(t, vmcommon.Ok, output.ReturnCode)
	require.Zero(t, remaining)
	require.Equal(t, credited, w.sp279World.root(), "re-credit returns to the identical canonical root")
	qualRecordPut(t, f.s.qualNativeStore, memberKey, []byte("malformed but rooted final member"))
	root, err = f.s.Commit()
	require.NoError(t, err)
	h.ExecutionResults[0].BaseExecutionResult.RootHash = root
	f.w.Account.Header = f.encode(t, h)
	f.w.HeaderProof = f.proof(t, h, f.w.Account.Header)
	f.metas[0].ShardInfoProposal[0].HeaderHash = f.hash(f.w.Account.Header)
	f.rechain(t)
	w.block.hash, w.block.header = f.bHash, f.w.Consumer
	badMember := witness(memberKey)
	freshOwner, _ = rebuild()
	beforeMalformed := w.sp279World.root()
	beforeMalformedJournal := w.store.JournalLen()
	_, err = freshOwner.CreditCanonicalRegistryDelta(token, shard, badMember, witness(shardMemberKey(token)), sp279Delta.Completion)
	require.ErrorIs(t, err, ErrRegistrationEffects, "a rooted malformed member is still not a native registry result")
	require.Equal(t, beforeMalformed, w.sp279World.root())
	require.Equal(t, beforeMalformedJournal, w.store.JournalLen())
}

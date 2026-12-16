package processing

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"math/big"
	"path/filepath"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/marshal"
	crypto "github.com/multiversx/mx-chain-crypto-go"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/drwa"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/drwaBuilders"
	"github.com/multiversx/mx-chain-go/vm"
)

// SP2-23 audit item O-3, part 1: the first consumer's completion - the
// issuer's activation transaction and the canonical phase acknowledgement of
// the last shard - executed through the REAL V3 metachain block processor
// (ProcessBlockProposal), then the block reverted (RevertBlockProposalState)
// and executed again. The world is the factory-built registration world of
// TestQualClaudeSP223ActivationCompletesTheRegistrationWrittenPhase (the
// token registered by the product's transaction, three factory-built shards,
// the shards' acknowledgements), whose metachain node is put under the F6
// chain's block processor. Every input is that world's SYNTHETIC test input;
// nothing here is an authentic-source item.

// qualClaudeO3World is that world with its block processor.
type qualClaudeO3World struct {
	reached *qualSP238HReached
	reg     *qualSP238Registering
	a       *qualSP238HActivation
	c       *qualF6Chain
	phase   qualClaudeSP223Phase
	keys    [][]byte
	names   []string
}

// qualClaudeO3Observation is everything the revert must restore.
type qualClaudeO3Observation struct {
	root, peerRoot       []byte
	journal, peerJournal int
	records              [][]byte
	regulated            bool
}

type qualX71FixedIssuerKeyGen struct {
	crypto.KeyGenerator
	key crypto.PrivateKey
}

func (g *qualX71FixedIssuerKeyGen) GeneratePair() (crypto.PrivateKey, crypto.PublicKey) {
	return g.key, g.key.GeneratePublic()
}

func qualClaudeO3New(t *testing.T, sameIssuerAs ...*qualClaudeO3World) *qualClaudeO3World {
	t.Helper()
	family := core.SemiFungibleESDT
	w := &qualClaudeO3World{}
	var reg *qualSP238Registering
	register := qualClaudeSP223RegisterCapturing(family, &reg)
	if len(sameIssuerAs) != 0 {
		require.Len(t, sameIssuerAs, 1)
		prior := sameIssuerAs[0]
		register = func(t *testing.T, lease *qualSP238HLease, shards []*qualSP222Shard, domain []byte) *qualSP238HRegistered {
			lease.keyGen = &qualX71FixedIssuerKeyGen{KeyGenerator: lease.keyGen, key: prior.reg.key}
			return qualClaudeSP223RegisterCapturing(family, &reg)(t, lease, shards, domain)
		}
	}
	reached := qualSP238HPathByTransaction(t, register, family)
	a := qualSP238HActivationOver(t, reached, reg.key, reg.issuer, reg.nonce, qualSP238HActivationMaterial{sets: reg.sets,
		scope: drwaBuilders.Scope(reg.domain, reg.owner, qualSP238Programme), programme: qualSP238Programme,
		closurePlan: reg.intent.ClosurePlan, hash: reg.hash}, family)
	w.reached, w.reg, w.a = reached, reg, a
	w.phase = qualClaudeSP223ExpectedPhase(reg, reached.token)
	status, bitmap := reached.phaseStatus()
	require.Equal(t, "PENDING", status)
	require.Equal(t, []byte{7}, bitmap)
	return w
}

// open ends the setup fixture's directly evaluated block, commits the
// world, and puts the real block processor over it: the proposed block then
// owns the next evaluation and its rollback from a clean journal.
func (w *qualClaudeO3World) open(t *testing.T, asConsumer bool) {
	t.Helper()
	lease := w.reached.lease
	w.reached.endEvaluation()
	// The path's consuming B has already applied its first two ACKs. For
	// another canonical receiving proposal, commit B and execute its child:
	// replaying B itself would reuse B's retained predecessor slot.
	lease.owners.EndBlock(asConsumer)
	userRoot, err := lease.node.user.Commit()
	require.NoError(t, err)
	peerRoot, err := lease.node.peer.Commit()
	require.NoError(t, err)
	consumer := w.reached.final.consumer
	w.c = &qualF6Chain{t: t, r: w.reg, w: lease, last: consumer, hash: w.reached.final.consumerHash, nonce: consumer.Nonce,
		round: consumer.Round, root: bytes.Clone(userRoot), peerRoot: bytes.Clone(peerRoot),
		move: lease.source.FeeHandler.ComputeGasLimit(&transaction.Transaction{})}
	w.c.blocks = w.c.newMetaProcessor()
	token, epoch := w.a.token, drwaBuilders.U64(1)
	protected := func(s string, suffix []byte) []byte { return append([]byte(core.ProtectedKeyPrefix+s), suffix...) }
	w.keys = [][]byte{
		w.reached.registered.phaseKey,
		protected(w.phase.receiptKey, nil),
		protected(w.phase.intent, nil),
		protected("DRWA@registration@activation@", token),
		protected("DRWA@CEB@", drwaBuilders.Frame(token, epoch)),
		protected("DRWA@currentCEB@", drwaBuilders.Frame(token)),
		protected("DRWA@lifecycle@", drwaBuilders.Frame(token)),
		protected("DRWA@registry@count", nil),
		protected("DRWA@membership@", token),
	}
	w.names = []string{"phase", "creation receipt", "consumed intent", "activation record", "CEB body", "current CEB", "lifecycle", "registry count", "membership"}
}

func (w *qualClaudeO3World) take(t *testing.T) qualClaudeO3Observation {
	t.Helper()
	node := w.reached.lease.node
	var o qualClaudeO3Observation
	for _, key := range w.keys {
		o.records = append(o.records, bytes.Clone(w.a.value(node.user, key)))
	}
	var err error
	o.root, err = node.user.RootHash()
	require.NoError(t, err)
	o.peerRoot, err = node.peer.RootHash()
	require.NoError(t, err)
	o.root, o.peerRoot = bytes.Clone(o.root), bytes.Clone(o.peerRoot)
	o.journal, o.peerJournal = node.user.JournalLen(), node.peer.JournalLen()
	o.regulated, err = node.owner.ClassifyToken(w.a.token)
	require.NoError(t, err)
	return o
}

// equal asserts every part of two observations separately, so that a failure
// names the record.
func (w *qualClaudeO3World) equal(t *testing.T, want, got qualClaudeO3Observation, why string) {
	t.Helper()
	require.Equal(t, want.root, got.root, "%s: user root", why)
	require.Equal(t, want.peerRoot, got.peerRoot, "%s: peer root", why)
	require.Equal(t, want.journal, got.journal, "%s: user journal", why)
	require.Equal(t, want.peerJournal, got.peerJournal, "%s: peer journal", why)
	for i, name := range w.names {
		require.Equal(t, want.records[i], got.records[i], "%s: %s", why, name)
	}
	require.Equal(t, want.regulated, got.regulated, "%s: classification", why)
}

func (w *qualClaudeO3World) phaseStatus(t *testing.T) (string, []byte) {
	t.Helper()
	return w.reached.phaseStatus()
}

// proposal runs the block through ProcessBlockProposal and checks that it is
// the block in execution; it does not commit.
func (w *qualClaudeO3World) proposal(t *testing.T, header *block.MetaBlockV3, hash []byte, mb *block.MiniBlock) data.BaseExecutionResultHandler {
	t.Helper()
	c := w.c
	result, err := c.blocks.ProcessBlockProposal(header, hash, &block.Body{MiniBlocks: []*block.MiniBlock{mb}})
	require.NoError(t, err)
	require.NotNil(t, result)
	require.NoError(t, c.executionError())
	executing, _, _, err := w.reached.lease.owners.ExecutingBlock()
	require.NoError(t, err)
	require.Equal(t, hash, executing, "the V3 executing context is this block")
	return result
}

// The native finality importer roots B's predecessor link when the child
// proposal starts. An empty proposal of that exact header supplies the
// independent root against which a refused transaction is compared.
func (w *qualClaudeO3World) linkOnlyRoot(t *testing.T, header *block.MetaBlockV3, hash []byte) ([]byte, int) {
	t.Helper()
	before := w.take(t)
	_, err := w.c.blocks.ProcessBlockProposal(header, hash, &block.Body{})
	require.NoError(t, err)
	require.NoError(t, w.c.executionError())
	root, err := w.reached.lease.node.user.RootHash()
	require.NoError(t, err)
	journal := w.reached.lease.node.user.JournalLen()
	w.revert(t)
	w.equal(t, before, w.take(t), "after link-only control revert")
	return bytes.Clone(root), journal
}

func (w *qualClaudeO3World) revert(t *testing.T) {
	t.Helper()
	require.NoError(t, w.c.blocks.RevertBlockProposalState())
	_, _, _, err := w.reached.lease.owners.ExecutingBlock()
	require.ErrorIs(t, err, drwa.ErrFinalityImport, "no block in execution after the revert")
	require.NoError(t, w.c.executionError())
}

// consumerProposal is the child of the path's already committed consuming B.
// The native finality import writes B's predecessor slot during this child,
// so the canonical proof remains anchored in the committed M/H/S chain.
func (w *qualClaudeO3World) consumerProposal() (*block.MetaBlockV3, []byte) {
	c, prior := w.c, w.reached.final.consumer
	c.round++
	child := &block.MetaBlockV3{Nonce: prior.Nonce + 1, Round: c.round, Epoch: prior.Epoch,
		TimestampMs: prior.TimestampMs, ChainID: bytes.Clone(prior.ChainID),
		PrevHash: bytes.Clone(c.hash), PrevRandSeed: bytes.Clone(prior.RandSeed),
		LastExecutionResult: &block.MetaExecutionResultInfo{ExecutionResult: &block.BaseMetaExecutionResult{
			BaseExecutionResult: &block.BaseExecutionResult{HeaderHash: bytes.Clone(c.hash), HeaderNonce: c.nonce,
				RootHash: bytes.Clone(c.root)}, ValidatorStatsRootHash: bytes.Clone(c.peerRoot),
			AccumulatedFeesInEpoch: big.NewInt(0), DevFeesInEpoch: big.NewInt(0)}}}
	return child, c.hashOf(child)
}

// pool signs and pools a call to the ESDT contract by the issuer, with the
// nonce the issuer's next transaction takes (the same original is pooled
// again for the second execution: the pool keeps it).
func (w *qualClaudeO3World) pool(call string, gas uint64) *block.MiniBlock {
	c := w.c
	tx, hash, receipt := c.original(w.a.key, w.a.issuer, w.a.nonce, big.NewInt(0), gas, call)
	return c.pool(w.a.issuer, tx, hash, receipt)
}

func (w *qualClaudeO3World) activationCall() string {
	a := w.a
	return vm.DRWAActivationFunction + "@" + hex.EncodeToString(a.token) + "@" + hex.EncodeToString(a.genesis) + "@" + hex.EncodeToString(a.certificates) +
		"@" + hex.EncodeToString(drwaBuilders.Frame(a.materials()...))
}

// TestQualClaudeSP223O3ActivationV3ProposalRevertAndReExecution: the issuer's
// activation, in a V3 block processed by ProcessBlockProposal, completes the
// registration-written phase (COMPLETE, every shard credited), writes the
// activation, CEB, current-CEB and lifecycle records and replicates carriers;
// the reverted proposal restores the root, peer root, journals, phase and
// every DRWA record exactly; the SAME block executed again gives the same
// result, root, outcome, phase and records; and it reverts to the same state
// once more.
func TestQualClaudeSP223O3ActivationV3ProposalRevertAndReExecution(t *testing.T) {
	w := qualClaudeO3New(t)
	w.open(t, false)
	c, a := w.c, w.a
	before := w.take(t)
	require.Zero(t, before.journal)
	require.Zero(t, before.peerJournal)
	status, bitmap := w.phaseStatus(t)
	require.Equal(t, "PENDING", status)
	require.Equal(t, []byte{7}, bitmap)
	written := &batch.Batch{}
	require.NoError(t, (&marshal.GogoProtoMarshalizer{}).Unmarshal(written, before.records[0]))
	require.Len(t, written.Data, 5)
	require.Equal(t, w.phase.binding, written.Data[0], "the phase is under the registration-written binding")
	// Derive the complete expected transition before executing the proposal.
	// The binding comes from the registration inputs; all three ACK entries
	// are the prior committed readiness evidence, not outputs of activation.
	frame := drwaBuilders.Frame
	acks := &batch.Batch{}
	require.NoError(t, (&marshal.GogoProtoMarshalizer{}).Unmarshal(acks, written.Data[3]))
	require.Len(t, acks.Data, 3)
	for i, ack := range acks.Data {
		require.NotEmpty(t, ack, "prior credited shard %d", i)
	}
	ackBytes := frame(acks.Data...)
	commitment := a.hash(frame(w.phase.binding, []byte{7}, ackBytes))
	require.Equal(t, frame(w.phase.binding, []byte("PENDING"), []byte{7}, ackBytes, commitment), before.records[0])
	wantPhase := frame(w.phase.binding, []byte("COMPLETE"), []byte{7}, ackBytes, commitment)
	wantActivation := frame(a.token, w.reg.intentID, []byte("Active"), commitment)
	identity := a.hash(frame(w.phase.fields[0], w.phase.fields[1], w.phase.fields[3], w.phase.fields[10]))
	wantObservation := "DRWAConvergenceComplete|" + string(identity) + "|" + string(commitment)
	require.Equal(t, w.phase.receipt, before.records[1])
	require.Equal(t, drwaBuilders.Frame(w.reg.body, []byte("CONSUMED"), a.token), before.records[2])
	require.Equal(t, drwaBuilders.Frame(a.token, w.reg.intentID, []byte("BootstrapDeny")), before.records[3])
	for i := 4; i <= 6; i++ {
		require.Empty(t, before.records[i], "%s: no activation state before the original", w.names[i])
	}
	require.True(t, before.regulated, "the registered token is regulated")

	miniBlock := w.pool(w.activationCall(), 60_000_000)
	header, headerHash := c.next()

	first := w.proposal(t, header, headerHash, miniBlock)
	outcome := c.w.outcome()
	require.NotEmpty(t, outcome)
	require.True(t, strings.HasPrefix(outcome[0], "DRWAConvergenceComplete|"), "%q", outcome)
	require.Equal(t, wantObservation, outcome[0], "exact phase-completion observation")
	for _, line := range outcome {
		require.False(t, strings.HasPrefix(line, "signalError|"), "%q", line)
	}
	executed := w.take(t)
	require.NotEqual(t, before.root, executed.root, "the activation block wrote")
	status, bitmap = w.phaseStatus(t)
	require.Equal(t, "COMPLETE", status)
	require.Equal(t, []byte{7}, bitmap)
	require.NotEqual(t, before.records[0], executed.records[0], "the phase record changed")
	record := &batch.Batch{}
	require.NoError(t, (&marshal.GogoProtoMarshalizer{}).Unmarshal(record, executed.records[0]))
	require.Equal(t, w.phase.binding, record.Data[0], "the completed phase keeps the registration-written binding")
	require.Equal(t, wantPhase, executed.records[0], "complete expected phase bytes")
	require.Equal(t, before.records[1], executed.records[1], "the creation receipt is unchanged")
	require.Equal(t, before.records[2], executed.records[2])
	require.NotEqual(t, before.records[3], executed.records[3], "the Activation record is no longer BootstrapDeny")
	require.Equal(t, wantActivation, executed.records[3], "complete expected Active record")
	require.Equal(t, a.genesis, executed.records[4])
	epoch := drwaBuilders.U64(1)
	require.Equal(t, drwaBuilders.Frame(epoch, a.hash(a.genesis)), executed.records[5])
	require.Equal(t, drwaBuilders.Frame(a.token, epoch, []byte("SETUP")), executed.records[6])
	require.Equal(t, before.records[7:], executed.records[7:], "the registry is unchanged")

	w.revert(t)
	w.equal(t, before, w.take(t), "after the revert")
	status, bitmap = w.phaseStatus(t)
	require.Equal(t, "PENDING", status, "the reverted block's completion is gone")
	require.Equal(t, []byte{7}, bitmap)

	// The same block again: the pooled original is the same object.
	second := w.proposal(t, header, headerHash, miniBlock)
	require.Equal(t, first, second, "the same execution result")
	require.Equal(t, outcome, c.w.outcome(), "the same outcome")
	w.equal(t, executed, w.take(t), "the re-executed block")
	status, bitmap = w.phaseStatus(t)
	require.Equal(t, "COMPLETE", status)
	require.Equal(t, []byte{7}, bitmap)

	// ... and it reverts to the same state once more.
	w.revert(t)
	w.equal(t, before, w.take(t), "after the second revert")
	t.Logf("CLAUDE_SP223_O3 activation %s: outcome %d lines", a.token, len(outcome))
}

// qualClaudeO3LastShard is the shard whose acknowledgement the ACK test
// executes in the block.
const qualClaudeO3LastShard = 2

// uncreditLastShard puts the world's committed state at the moment before the
// last shard's acknowledgement: the phase record of the registration, with
// the first two shards credited (bitmap 3, the third entry of the
// acknowledgement frame empty) and its record hash recomputed. Everything
// else of the world stays as the path left it. It returns the phase the
// path wrote (every shard credited), the record the block must recreate.
func (w *qualClaudeO3World) uncreditLastShard(t *testing.T) (credited []byte) {
	t.Helper()
	meta := w.reached.lease.node.user
	credited = bytes.Clone(w.a.value(meta, w.reached.registered.phaseKey))
	record := &batch.Batch{}
	marshaller := &marshal.GogoProtoMarshalizer{}
	require.NoError(t, marshaller.Unmarshal(record, credited))
	require.Len(t, record.Data, 5)
	acks := &batch.Batch{}
	require.NoError(t, marshaller.Unmarshal(acks, record.Data[3]))
	require.Len(t, acks.Data, 3)
	for i, entry := range acks.Data {
		require.NotEmpty(t, entry, "shard %d was credited by the path", i)
	}
	bitmap := []byte{3}
	entries := [][]byte{acks.Data[0], acks.Data[1], nil}
	frame := drwaBuilders.Frame
	ackFrame := frame(entries...)
	uncredited := frame(record.Data[0], record.Data[1], bitmap, ackFrame, w.reg.hash(frame(record.Data[0], bitmap, ackFrame)))
	account, err := meta.LoadAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue(w.reached.registered.phaseKey, uncredited))
	require.NoError(t, meta.SaveAccount(account))
	_, err = meta.Commit()
	require.NoError(t, err)
	status, got := w.phaseStatus(t)
	require.Equal(t, "PENDING", status)
	require.Equal(t, bitmap, got)
	return credited
}

// acknowledgeCall is the last shard's canonical phase acknowledgement, the
// call the path presents (qualSP238HPathWith, "present"): the evidence of
// both of the shard's items in its finalised state, what the shard hashed
// of the type item, the applied legs and the membership.
func (w *qualClaudeO3World) acknowledgeCall(t *testing.T, executed []byte, burn byte) string {
	t.Helper()
	r, token := w.reached, w.reached.token
	shard := uint32(qualClaudeO3LastShard)
	s := r.shards[shard]
	h, frame := r.hash, r.frame
	ackKey := append([]byte(core.ProtectedKeyPrefix+"DRWA@convergenceAck@"), h(r.registered.binding)...)
	stateKey := append([]byte(core.ProtectedKeyPrefix+"DRWA@bootstrapStateAck@"), h(r.registered.binding)...)
	typeKey := append([]byte(core.ProtectedKeyPrefix+core.ESDTKeyIdentifier), token...)
	memberKey := append([]byte(core.ProtectedKeyPrefix+"DRWA@membership@"), token...)
	account, err := s.store.LoadAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	typeItem, _, err := account.(state.UserAccountHandler).RetrieveValue(typeKey)
	require.NoError(t, err)
	ids, err := w.reached.lease.owners.DRWABurnForAllReadiness().Effects([]byte(token))
	require.NoError(t, err)
	require.Len(t, ids, 2)
	var applied [][]byte
	for _, id := range ids {
		key, value, appliedErr := drwaAdminEffectFunctionOf(s.builtIns).AppliedLeg(id)
		require.NoError(t, appliedErr)
		applied = append(applied, key, value)
	}
	arguments := [][]byte{[]byte(drwa.ConvergenceFamilyBootstrap), []byte(drwa.BootstrapReadinessPhase), []byte(token),
		binary.BigEndian.AppendUint32(nil, shard), executed, r.final.evidence(int(shard), s.store, ackKey),
		r.final.evidence(int(shard), s.store, stateKey), h(frame(typeKey, typeItem)), {burn}, frame(applied...), h(frame(memberKey, []byte{1}))}
	call := drwa.PhaseAcknowledgeFunctionName
	for _, argument := range arguments {
		call += "@" + hex.EncodeToString(argument)
	}
	return call
}

// TestQualClaudeSP223O3PhaseAcknowledgementV3ProposalRevertAndReExecution:
// the last shard's canonical phase acknowledgement, in a V3 block processed
// by ProcessBlockProposal, credits the shard (PENDING with every shard
// credited, the record the path wrote); the reverted proposal restores root,
// journals, phase and records exactly; the SAME block executed again gives
// the same result, outcome, root, phase and records. An acknowledgement
// naming another executed header is refused with the ordinary denial, in a
// block that writes nothing.
func TestQualClaudeSP223O3PhaseAcknowledgementV3ProposalRevertAndReExecution(t *testing.T) {
	w := qualClaudeO3New(t)
	credited := w.uncreditLastShard(t)
	w.open(t, true)
	c, r := w.c, w.reached
	before := w.take(t)
	require.Zero(t, before.journal)
	require.Zero(t, before.peerJournal)
	executedHeader := r.hash(r.final.executed[qualClaudeO3LastShard])

	// A refused acknowledgement: another executed header than the evidence's.
	refusedBlock := w.pool(w.acknowledgeCall(t, r.hash([]byte("another executed header")), 0), 60_000_000)
	refusedHeader, refusedHash := w.consumerProposal()
	linkOnly, linkJournal := w.linkOnlyRoot(t, refusedHeader, refusedHash)
	w.proposal(t, refusedHeader, refusedHash, refusedBlock)
	refused := c.w.outcome()
	require.Len(t, refused, 1, "%q", refused)
	require.True(t, strings.HasPrefix(refused[0], "signalError|") && strings.HasSuffix(refused[0], "|DRWA registration driver operation refused"), "%q", refused)
	status, bitmap := w.phaseStatus(t)
	require.Equal(t, "PENDING", status)
	require.Equal(t, []byte{3}, bitmap, "the refused acknowledgement credited nobody")
	// The native incoming SC call saves its local destination account
	// before taking the VM failure snapshot (processorV2.prepareExecution).
	// The remote sender is not saved here. This single no-op journal entry
	// survives the transaction refusal, but no root or record may change.
	wantRefused := before
	wantRefused.root = linkOnly
	wantRefused.journal = linkJournal + 1
	w.equal(t, wantRefused, w.take(t), "immediately after refused block, before revert")
	w.revert(t)
	w.equal(t, before, w.take(t), "after the refused block's revert")

	miniBlock := w.pool(w.acknowledgeCall(t, executedHeader, 0), 60_000_000)
	header, headerHash := w.consumerProposal()
	first := w.proposal(t, header, headerHash, miniBlock)
	outcome := c.w.outcome()
	t.Logf("CLAUDE_SP223_O3 acknowledgement outcome %q", outcome)
	for _, line := range outcome {
		require.False(t, strings.HasPrefix(line, "signalError|"), "%q", line)
	}
	executed := w.take(t)
	require.NotEqual(t, before.root, executed.root)
	status, bitmap = w.phaseStatus(t)
	require.Equal(t, "PENDING", status, "the phase completes only in the activation")
	require.Equal(t, []byte{7}, bitmap, "every shard credited")
	require.Equal(t, credited, executed.records[0], "the block recreated the record the path wrote")
	require.Equal(t, before.records[1:], executed.records[1:], "no other DRWA record changed")

	w.revert(t)
	w.equal(t, before, w.take(t), "after the revert")
	status, bitmap = w.phaseStatus(t)
	require.Equal(t, "PENDING", status)
	require.Equal(t, []byte{3}, bitmap, "the reverted acknowledgement is gone")

	second := w.proposal(t, header, headerHash, miniBlock)
	require.Equal(t, first, second, "the same execution result")
	require.Equal(t, outcome, c.w.outcome(), "the same outcome")
	w.equal(t, executed, w.take(t), "the re-executed block")
	status, bitmap = w.phaseStatus(t)
	require.Equal(t, "PENDING", status)
	require.Equal(t, []byte{7}, bitmap)
	w.revert(t)
	w.equal(t, before, w.take(t), "after the second revert")
}

// Same native metachain proposal and remote sender, but an ordinary ESDT
// read call with missing arguments. This pins the inherited one-entry
// failure-snapshot journal independently of the governed ACK refusal.
func TestQualClaudeSP223O3OrdinaryRefusalJournalControl(t *testing.T) {
	w := qualClaudeO3New(t)
	w.uncreditLastShard(t)
	w.open(t, true)
	before := w.take(t)
	require.Zero(t, before.journal)
	require.Zero(t, before.peerJournal)
	mb := w.pool("getTokenProperties", 60_000_000)
	header, hash := w.consumerProposal()
	linkOnly, linkJournal := w.linkOnlyRoot(t, header, hash)
	w.proposal(t, header, hash, mb)
	outcome := w.c.w.outcome()
	require.Len(t, outcome, 1, "%q", outcome)
	require.True(t, strings.HasPrefix(outcome[0], "signalError|") && strings.HasSuffix(outcome[0], "|"+vm.ErrInvalidNumOfArguments.Error()), "%q", outcome)
	want := before
	want.root = linkOnly
	want.journal = linkJournal + 1
	w.equal(t, want, w.take(t), "ordinary refusal before revert")
	w.revert(t)
	w.equal(t, before, w.take(t), "ordinary refusal after revert")
}

// Two factory-built metachain nodes execute the same positive receiving block.
// Node A retains the native interception receipt; node B has the identical
// original in its pool without a receipt. Their authenticated shard result,
// executing header, starting roots, validity and resulting roots must agree.
func TestQualX71SP223CanonicalReceivingIgnoresNativePoolReceiptHistory(t *testing.T) {
	firstWorld := qualClaudeO3New(t)
	worlds := []*qualClaudeO3World{firstWorld, qualClaudeO3New(t, firstWorld)}
	var before []qualClaudeO3Observation
	var headers []*block.MetaBlockV3
	var hashes, txHashes [][]byte
	var miniBlocks []*block.MiniBlock
	for i, w := range worlds {
		w.uncreditLastShard(t)
		w.open(t, true)
		before = append(before, w.take(t))
		executedHeader := w.reached.hash(w.reached.final.executed[qualClaudeO3LastShard])
		call := w.acknowledgeCall(t, executedHeader, 0)
		tx, txHash, receipt := w.c.original(w.a.key, w.a.issuer, w.a.nonce, big.NewInt(0), 60_000_000, call)
		miniBlock := w.c.pool(w.a.issuer, tx, txHash, receipt)
		pool := w.c.w.pool.(interface {
			NativeValidationReceiptFor([]byte, string, *transaction.Transaction) *nativeValidation.NativeValidationReceipt
			RemoveData([]byte, string)
		})
		require.NotNil(t, receipt, "the native interceptor checked the receiving original")
		require.Nil(t, pool.NativeValidationReceiptFor(txHash,
			process.ShardCacherIdentifier(miniBlock.SenderShardID, core.MetachainShardId), tx),
			"the ordinary phase ACK cannot retain a DRWA lease receipt")
		// The phase original does not require a retained interception receipt.
		// The earlier native registration did. Keep that actual intercepted
		// receipt in A's local pool and discard it from B's local pool;
		// neither registration original is in the receiving miniblock.
		regTx, regHash, regReceipt := w.reg.lastOriginal, w.reg.lastOriginalHash, w.reg.lastOriginalReceipt
		require.NotNil(t, regReceipt)
		regRoute := process.ShardCacherIdentifier(w.reg.shard, core.MetachainShardId)
		pool.RemoveData(regHash, regRoute)
		regEncoded, err := w.c.w.source.ProtoMarshalizer.Marshal(regTx)
		require.NoError(t, err)
		if i == 0 {
			w.c.w.pool.AddDataWithNativeValidationReceipt(regHash, regTx, len(regEncoded), regRoute, regReceipt)
			require.Same(t, regReceipt, pool.NativeValidationReceiptFor(regHash, regRoute, regTx), "node A retains its real registration interception receipt")
		} else {
			w.c.w.pool.AddData(regHash, regTx, len(regEncoded), regRoute)
			require.Nil(t, pool.NativeValidationReceiptFor(regHash, regRoute, regTx), "node B has no local interception receipt")
		}
		header, headerHash := w.consumerProposal()
		headers, hashes, txHashes = append(headers, header), append(hashes, headerHash), append(txHashes, txHash)
		miniBlocks = append(miniBlocks, miniBlock)
	}
	require.Equal(t, before[0].root, before[1].root, "same pre-receiving consensus root")
	require.Equal(t, before[0].peerRoot, before[1].peerRoot, "same pre-receiving peer root")
	require.Equal(t, txHashes[0], txHashes[1], "same native original")
	require.Equal(t, hashes[0], hashes[1], "same consuming block")
	first := worlds[0].proposal(t, headers[0], hashes[0], miniBlocks[0])
	second := worlds[1].proposal(t, headers[1], hashes[1], miniBlocks[1])
	require.Equal(t, first, second, "same native execution result with different local receipt histories")
	require.Equal(t, worlds[0].c.w.outcome(), worlds[1].c.w.outcome(), "same receiving outcome")
	a, b := worlds[0].take(t), worlds[1].take(t)
	require.NotEqual(t, before[0].root, a.root)
	worlds[0].equal(t, a, b, "same rooted receiving state")
	for i, w := range worlds {
		_, bitmap := w.phaseStatus(t)
		require.Equal(t, []byte{7}, bitmap)
		w.revert(t)
		w.equal(t, before[i], w.take(t), "receiving revert")
	}
}

// The pre-credit metachain trie is committed and reconstructed before a new
// processing factory creates the receiving owner and first consumer. The old
// node is not used to acknowledge, recover or replay the shard's final item.
func TestQualX71SP223FactoryRebuildsReceivingConsumerAfterColdRestart(t *testing.T) {
	w := qualClaudeO3New(t)
	credited := w.uncreditLastShard(t)
	w.open(t, true)
	before := w.take(t)
	executed := w.reached.hash(w.reached.final.executed[qualClaudeO3LastShard])
	call := w.acknowledgeCall(t, executed, 0)
	header, headerHash := w.consumerProposal()
	store := w.reached.lease.node.user
	root, err := store.Commit()
	require.NoError(t, err)
	require.Equal(t, before.root, root)
	require.NoError(t, store.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
	require.Zero(t, store.JournalLen())
	rebuilt := qualSP238HLeaseNewWithFactory(t, store, qualSP238HClassifiedR1(t))
	require.NotSame(t, w.reached.lease.node.pcf, rebuilt.node.pcf)
	rebuiltRoot, err := store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, rebuiltRoot, "factory reconstruction does not change retained state")
	identity := qualA77Identity(t)
	unit, err := rebuilt.node.pcf.drwaIdentityOwner.open(filepath.Join(t.TempDir(), "chain-specific"),
		qualA77IdentityParameters(), identity, qualA77IdentityFresh(identity))
	require.NoError(t, err)
	t.Cleanup(func() { _ = unit.Close() })
	require.NoError(t, rebuilt.owners.BeginBlock(header, headerHash))
	_, endEvaluation, err := qualSP224Evaluate(t, rebuilt.node.hook, header)
	require.NoError(t, err)
	defer endEvaluation()
	beforeCall, err := store.RootHash()
	require.NoError(t, err)
	journalBeforeCall := store.JournalLen()
	parts := strings.Split(call, "@")
	require.Equal(t, drwa.PhaseAcknowledgeFunctionName, parts[0])
	args := make([][]byte, 0, len(parts)-1)
	for _, part := range parts[1:] {
		value, decodeErr := hex.DecodeString(part)
		require.NoError(t, decodeErr)
		args = append(args, value)
	}
	invoke := func(arguments [][]byte) *vmcommon.VMOutput {
		input := qualSP225ESDTCall(parts[0], arguments...)
		input.CurrentTxHash, input.GasProvided = w.reached.hash([]byte("rebuilt first consumer")), 1<<30
		output, runErr := rebuilt.node.system.RunSmartContractCall(input)
		require.NoError(t, runErr)
		return output
	}
	broken := make([][]byte, len(args))
	for i := range args {
		broken[i] = bytes.Clone(args[i])
	}
	broken[len(broken)-1][len(broken[len(broken)-1])-1] ^= 1
	refused := invoke(broken)
	require.Equal(t, vmcommon.UserError, refused.ReturnCode, "mutated canonical proof must refuse")
	unchanged, err := store.RootHash()
	require.NoError(t, err)
	require.Equal(t, beforeCall, unchanged)
	require.Equal(t, journalBeforeCall, store.JournalLen())
	result := invoke(args)
	require.Equal(t, vmcommon.Ok, result.ReturnCode, result.ReturnMessage)
	account, err := store.LoadAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	phase, _, err := account.(state.UserAccountHandler).RetrieveValue(w.reached.registered.phaseKey)
	require.NoError(t, err)
	require.Equal(t, credited, phase)
	creditedRoot, err := store.RootHash()
	require.NoError(t, err)
	require.NotEqual(t, beforeCall, creditedRoot)
	result = invoke(args)
	require.Equal(t, vmcommon.Ok, result.ReturnCode, "exact replay after rebuild cannot double credit")
	replayedRoot, err := store.RootHash()
	require.NoError(t, err)
	require.Equal(t, creditedRoot, replayedRoot)
	// Reorganise to the committed pre-credit root. A second fresh factory
	// must read that branch and re-credit through its own native consumer.
	require.NoError(t, store.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
	reorg := qualSP238HLeaseNewWithFactory(t, store, qualSP238HClassifiedR1(t))
	require.NotSame(t, rebuilt.node.pcf, reorg.node.pcf)
	reorgIdentity := qualA77Identity(t)
	reorgUnit, err := reorg.node.pcf.drwaIdentityOwner.open(filepath.Join(t.TempDir(), "reorg-chain"),
		qualA77IdentityParameters(), reorgIdentity, qualA77IdentityFresh(reorgIdentity))
	require.NoError(t, err)
	t.Cleanup(func() { _ = reorgUnit.Close() })
	require.NoError(t, reorg.owners.BeginBlock(header, headerHash))
	_, endReorgEvaluation, err := qualSP224Evaluate(t, reorg.node.hook, header)
	require.NoError(t, err)
	defer endReorgEvaluation()
	reorgInvoke := func(arguments [][]byte) *vmcommon.VMOutput {
		input := qualSP225ESDTCall(parts[0], arguments...)
		input.CurrentTxHash, input.GasProvided = w.reached.hash([]byte("reorg first consumer")), 1<<30
		output, runErr := reorg.node.system.RunSmartContractCall(input)
		require.NoError(t, runErr)
		return output
	}
	reorgBefore, err := store.RootHash()
	require.NoError(t, err)
	reorgJournal := store.JournalLen()
	require.Equal(t, vmcommon.UserError, reorgInvoke(broken).ReturnCode)
	reorgUnchanged, err := store.RootHash()
	require.NoError(t, err)
	require.Equal(t, reorgBefore, reorgUnchanged)
	require.Equal(t, reorgJournal, store.JournalLen())
	require.Equal(t, vmcommon.Ok, reorgInvoke(args).ReturnCode)
	reorgCredited, err := store.RootHash()
	require.NoError(t, err)
	require.Equal(t, creditedRoot, reorgCredited, "reorg branch reaches the same canonical credit")
	require.Equal(t, vmcommon.Ok, reorgInvoke(args).ReturnCode)
	reorgReplayed, err := store.RootHash()
	require.NoError(t, err)
	require.Equal(t, reorgCredited, reorgReplayed, "reorg replay cannot double credit")
}

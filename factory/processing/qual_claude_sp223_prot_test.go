package processing

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math/big"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/drwa"
	nativeValidation "github.com/multiversx/mx-chain-go/process/transaction"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/drwaBuilders"
	"github.com/multiversx/mx-chain-go/vm"
)

// SP2-23 protected findings TX-SP2-23-1-1, TA-SP2-23-1-1, O-3 and O-4 /
// DEFECTS 25, on the REAL V3 metachain block processor of the F6 chain world
// (factory-wired owners, metachain transaction processor, transaction
// preprocessor and pool, ProcessBlockProposal / RevertBlockProposalState /
// CommitBlockProposalState). Every value of the world is the F6 world's
// SYNTHETIC test input; nothing here is an authentic-source item.

// qualClaudeSP223Phase is the bootstrap readiness phase a registration of
// token must create, framed from the registration's independent inputs (the
// formula of e654aa782c), never read from the phase under check.
type qualClaudeSP223Phase struct {
	fields                       [][]byte
	binding, phase, receipt      []byte
	phaseKey, receiptKey, intent string
}

func qualClaudeSP223ExpectedPhase(r *qualSP238Registering, token string) qualClaudeSP223Phase {
	frame := drwaBuilders.Frame
	manager := drwa.ReservedManagerAddress()
	lineage := frame(r.domain, []byte(token), r.intentID, r.digest, []byte("CONSUMED"))
	identity := frame([]byte("BOOTSTRAP_READINESS"), r.intentID, []byte("TYPE_PROFILE_READINESS"), lineage)
	activation := frame([]byte(token), r.intentID, []byte("BootstrapDeny"))
	target := r.hash(frame(activation, r.intent.Family, r.intent.CreationProfile, manager, []byte{1}))
	authorities := drwaBuilders.DependencyCommitment(r.hash,
		drwaBuilders.Reference{Kind: append([]byte("authority:"), r.sets[0].Role...), ID: r.sets[0].ID, Version: r.sets[0].Version, Hash: r.sets[0].BodyHash},
		drwaBuilders.Reference{Kind: append([]byte("authority:"), r.sets[1].Role...), ID: r.sets[1].ID, Version: r.sets[1].Version, Hash: r.sets[1].BodyHash})
	dependencies := r.hash(frame([]byte("DRWA/BOOTSTRAP_DEPENDENCIES/experimental1"), authorities, r.intent.CreationProfile, r.intent.PublicSchema, r.intent.NetworkProfile))
	shards := frame([]byte{0, 0, 0, 0}, []byte{0, 0, 0, 1}, []byte{0, 0, 0, 2})
	predecessor := r.hash(frame([]byte(token), r.intentID, r.digest, r.body, manager))
	fields := [][]byte{[]byte("BOOTSTRAP_READINESS"), r.intentID, r.digest, []byte("TYPE_PROFILE_READINESS"), []byte(token),
		drwaBuilders.U64(1), target, dependencies, r.hash(shards), shards, lineage, predecessor}
	binding := frame(fields...)
	bitmap, acks := []byte{0}, frame(nil, nil, nil)
	return qualClaudeSP223Phase{fields: fields, binding: binding,
		phase:    frame(binding, []byte("PENDING"), bitmap, acks, r.hash(frame(binding, bitmap, acks))),
		receipt:  r.hash(binding),
		phaseKey: "DRWA@convergence@" + string(identity), receiptKey: "DRWA@convergenceReceipt@" + string(r.hash(identity)),
		intent: "DRWA@registration@intent@" + string(r.intentID)}
}

// errQualClaudeSP223Unadmitted marks the host's own refusal of an
// unadmitted family/phase pair in the alternates table.
var errQualClaudeSP223Unadmitted = errors.New("host refuses the family/phase pair")

// qualClaudeSP223Snapshot is everything a refusal must leave as it was.
type qualClaudeSP223Snapshot struct {
	root, phase, receipt, intent []byte
	journal                      int
}

func qualClaudeSP223Take(t *testing.T, c *qualF6Chain, p qualClaudeSP223Phase) qualClaudeSP223Snapshot {
	t.Helper()
	root, err := c.w.node.user.RootHash()
	require.NoError(t, err)
	return qualClaudeSP223Snapshot{root: bytes.Clone(root), journal: c.w.node.user.JournalLen(),
		phase: bytes.Clone(c.r.value(p.phaseKey)), receipt: bytes.Clone(c.r.value(p.receiptKey)), intent: bytes.Clone(c.r.value(p.intent))}
}

// Check every independently observed field, even if another one fails.
func qualR38SP223AssertPreserved(t *testing.T, before, after qualClaudeSP223Snapshot, nativeJournalBefore int, name string) {
	t.Helper()
	assert.Equal(t, before.root, after.root, "%s: root", name)
	// Included destination refusal: prepareExecution saves the existing
	// receiver before the rollback snapshot (processV2.go:363-369).
	// Its unchanged native account still has one journal entry.
	assert.Equal(t, nativeJournalBefore+1, after.journal, "%s: exactly one native destination journal entry", name)
	assert.Equal(t, before.phase, after.phase, "%s: phase", name)
	assert.Equal(t, before.receipt, after.receipt, "%s: receipt", name)
	assert.Equal(t, before.intent, after.intent, "%s: intent", name)
}

// Read serialized native destination account state, including its data-trie
// root. This is independent of the aggregate trie root and journal count.
func qualR38SP223DestinationBytes(t *testing.T, db *state.AccountsDB) []byte {
	t.Helper()
	account, err := db.GetExistingAccount(core.ESDTSCAddress)
	require.NoError(t, err)
	require.Equal(t, core.ESDTSCAddress, account.AddressBytes())
	raw, err := (&marshal.GogoProtoMarshalizer{}).Marshal(account)
	require.NoError(t, err)
	require.NotEmpty(t, raw)
	return bytes.Clone(raw)
}

// qualClaudeSP223Token is the token the native creator reports in the outcome.
func qualClaudeSP223Token(t *testing.T, seen []string) string {
	t.Helper()
	token := ""
	for _, line := range seen {
		require.False(t, strings.HasPrefix(line, "signalError|"), "the registration is accepted: %q", line)
		if strings.HasPrefix(line, "upgradeProperties|") {
			token = strings.Split(line, "|")[1]
		}
	}
	require.Regexp(t, "^TOKEN-[0-9a-f]{6}$", token, "%q", seen)
	return token
}

// O-3 (governed V3 effect and recovery), O-4 / DEFECTS 25 (no dependence on
// node-local receipt history on the POSITIVE path) and TX-SP2-23-1-1 (the
// bootstrap phase and consumed-intent lineage bound at the original
// registration boundary, in the same operation, with alternate action,
// digest, family and phase refused):
//
//  1. the registration's V3 block is processed with the original pooled
//     WITH its interception receipt; the phase, receipt record, consumed
//     intent and the uncommitted root are observed;
//  2. the block proposal is reverted (the async executor's failure path):
//     root, peer root and journal return to the committed state, no phase,
//     no receipt record, the intent OPEN, no executing block;
//  3. the original is taken out of the pool and re-added WITHOUT a receipt
//     (as RestoreBlockDataIntoPools re-adds it): the pool has no receipt for
//     it, and the SAME block re-executes to the identical root, phase,
//     receipt record, intent and outcome, and commits;
//  4. the committed phase and receipt record equal the independently framed
//     bytes; the installed family owner accepts that exact binding and
//     refuses each alternate field with ErrBootstrapReadiness, root,
//     journal, phase, receipt record and intent unchanged;
//  5. the next V3 block replays the registration: the phase, receipt record
//     and registry are unchanged.
func TestQualClaudeSP223RegistrationPhaseV3RecoveryAndReceiptIndependence(t *testing.T) {
	c := qualF6NewChain(t)
	c.sendIntent()
	r := c.r
	user, peer := c.w.node.user, c.w.node.peer
	owner := c.w.owners.FinalityImport
	committedRoot, committedPeer := bytes.Clone(c.root), bytes.Clone(c.peerRoot)
	exact := c.move + qualF6LiveESDTGas + qualF6LiveESDTGas + c.carriers

	tx, txHash, receipt := c.original(r.key, r.issuer, r.nonce, big.NewInt(1000), exact, r.registrationCall())
	r.nonce++
	require.NotNil(t, receipt, "the interception gives a receipt")
	header, headerHash := c.next()
	miniBlock := c.pool(r.issuer, tx, txHash, receipt)
	route := process.ShardCacherIdentifier(miniBlock.SenderShardID, core.MetachainShardId)
	receipts := c.w.pool.(interface {
		NativeValidationReceiptFor([]byte, string, *transaction.Transaction) *nativeValidation.NativeValidationReceipt
	})
	require.NotNil(t, receipts.NativeValidationReceiptFor(txHash, route, tx), "attempt 1: the pool holds the receipt")

	// 1. With the receipt.
	_, err := c.blocks.ProcessBlockProposal(header, headerHash, &block.Body{MiniBlocks: []*block.MiniBlock{miniBlock}})
	require.NoError(t, err)
	require.NoError(t, c.executionError())
	executing, _, _, err := owner.ExecutingBlock()
	require.NoError(t, err)
	require.Equal(t, headerHash, executing, "the V3 executing context is this block")
	withReceipt := c.w.outcome()
	token := qualClaudeSP223Token(t, withReceipt)
	p := qualClaudeSP223ExpectedPhase(r, token)
	first := qualClaudeSP223Take(t, c, p)
	require.NotEqual(t, committedRoot, first.root)
	require.Equal(t, p.phase, first.phase, "the registration operation created the bootstrap phase")
	require.Equal(t, p.receipt, first.receipt)
	require.Equal(t, drwaBuilders.Frame(r.body, []byte("CONSUMED"), []byte(token)), first.intent)
	// D17: the token is classified regulated in the same execution, before
	// the native creator's shard effects, which the effects owner withholds.
	effects := func() map[string]int {
		_, withheld, withheldErr := c.w.owners.DRWARegistrationEffects().Withheld([]byte(token))
		t.Logf("CLAUDE_SP223 withheld %d err %v", len(withheld), withheldErr)
		names := map[string]int{}
		for _, effect := range withheld {
			names[strings.Split(string(effect.Transfer.Data), "@")[0]]++
		}
		return names
	}
	regulated, err := c.w.node.owner.ClassifyToken([]byte(token))
	require.NoError(t, err)
	require.True(t, regulated, "classified regulated inside the executing block")
	withheldNames := map[string]int{"ESDTSetBurnRoleForAll": 3, "ESDTSetTokenType": 3, "ESDTUnSetBurnRoleForAll": 3}
	require.Equal(t, withheldNames, effects())

	// 2. Recovery: the proposal is reverted.
	require.NoError(t, c.blocks.RevertBlockProposalState())
	_, _, _, err = owner.ExecutingBlock()
	require.ErrorIs(t, err, drwa.ErrFinalityImport)
	reverted := qualClaudeSP223Take(t, c, p)
	require.Equal(t, committedRoot, reverted.root)
	peerRoot, err := peer.RootHash()
	require.NoError(t, err)
	require.Equal(t, committedPeer, peerRoot)
	require.Zero(t, reverted.journal)
	require.Empty(t, reverted.phase, "no phase survives the reverted proposal")
	require.Empty(t, reverted.receipt)
	require.Equal(t, drwaBuilders.Frame(r.body, []byte("OPEN"), nil), reverted.intent)
	require.NoError(t, c.executionError())
	// The in-memory execution candidate is discarded by the next
	// BeginExecution, not by the revert (nativeClassification.go
	// beginLocked); observed here, asserted after a replacing block in
	// TestQualClaudeSP223RevertedRegistrationIsAbsentFromTheReplacingBlock.
	regulated, err = c.w.node.owner.ClassifyToken([]byte(token))
	t.Logf("CLAUDE_SP223 after revert, before the next begin: candidate regulated %v err %v; withheld %v", regulated, err, effects())

	// 3. Restored into the pool without the receipt; the same block again.
	c.w.pool.(interface{ RemoveData([]byte, string) }).RemoveData(txHash, route)
	encoded, err := c.w.source.ProtoMarshalizer.Marshal(tx)
	require.NoError(t, err)
	c.w.pool.AddData(txHash, tx, len(encoded), route)
	require.Nil(t, receipts.NativeValidationReceiptFor(txHash, route, tx), "attempt 2: no node-local receipt")
	require.NoError(t, c.execute(header, headerHash, miniBlock))
	require.NoError(t, c.executionError())
	withoutReceipt := c.w.outcome()
	require.Equal(t, withReceipt, withoutReceipt, "the same outcome without the node-local receipt")
	second := qualClaudeSP223Take(t, c, p)
	require.Equal(t, first.root, second.root, "the same block root without the node-local receipt")
	require.Equal(t, first.phase, second.phase)
	require.Equal(t, first.receipt, second.receipt)
	require.Equal(t, first.intent, second.intent)
	require.Zero(t, user.JournalLen())
	regulated, err = c.w.node.owner.ClassifyToken([]byte(token))
	require.NoError(t, err)
	require.True(t, regulated, "classified again by the re-executed block")
	require.Equal(t, withheldNames, effects())

	// 4. The bound phase, and the installed family owner's refusals.
	host := c.w.owners.DRWAConvergenceHost()
	// The host refuses a family/phase pair it does not admit before any
	// owner is asked (errConvergence, unexported: matched by its text); the
	// bootstrap family owner refuses every other changed field.
	const unadmitted = "invalid DRWA convergence construction"
	verify := func(name string, raw []byte, want error) {
		t.Helper()
		err := host.VerifyTransition(raw)
		switch {
		case want == nil:
			require.NoError(t, err, name)
		case want == errQualClaudeSP223Unadmitted:
			require.EqualError(t, err, unadmitted, name)
		default:
			require.ErrorIs(t, err, want, name)
		}
		require.Equal(t, second, qualClaudeSP223Take(t, c, p), "%s: root, journal, phase, receipt record and intent unchanged", name)
	}
	verify("the exact binding", p.binding, nil)
	for _, alternate := range []struct {
		name  string
		index int
		value []byte
		want  error
	}{
		{"family", 0, []byte(drwa.ConvergenceFamilySetup), errQualClaudeSP223Unadmitted},
		{"action", 1, r.hash([]byte("another intent")), drwa.ErrBootstrapReadiness},
		{"digest", 2, r.hash([]byte("another digest")), drwa.ErrBootstrapReadiness},
		{"phase", 3, []byte("ANOTHER_PHASE"), errQualClaudeSP223Unadmitted},
		{"target", 6, r.hash([]byte("another target")), drwa.ErrBootstrapReadiness},
		{"dependencies", 7, r.hash([]byte("other dependencies")), drwa.ErrBootstrapReadiness},
		{"lineage", 10, drwaBuilders.Frame(r.domain, []byte(token), r.intentID, r.digest, []byte("OPEN")), drwa.ErrBootstrapReadiness},
		{"predecessor", 11, r.hash([]byte("unrelated predecessor observation")), drwa.ErrBootstrapReadiness},
	} {
		changed := append([][]byte(nil), p.fields...)
		changed[alternate.index] = alternate.value
		verify(alternate.name, drwaBuilders.Frame(changed...), alternate.want)
	}
	verify("the exact binding again", p.binding, nil)

	// 5. Successive V3 context: the registration replayed in the next block.
	peerBeforeReplay, err := peer.RootHash()
	require.NoError(t, err)
	peerBeforeReplay = bytes.Clone(peerBeforeReplay)
	peerReplayJournal := peer.JournalLen()
	replayReadbacks := 0
	var replayJournal int
	var replayDestination []byte
	c.w.transactionBefore = func(tx *transaction.Transaction) {
		require.Equal(t, core.ESDTSCAddress, tx.RcvAddr)
		replayJournal = user.JournalLen()
		require.Equal(t, second.journal, replayJournal)
		replayDestination = qualR38SP223DestinationBytes(t, user)
	}
	c.w.transactionReadback = func(_ *transaction.Transaction) {
		qualR38SP223AssertPreserved(t, second, qualClaudeSP223Take(t, c, p), replayJournal, "replay before block commit")
		require.Equal(t, replayDestination, qualR38SP223DestinationBytes(t, user), "unchanged native receiver")
		got, readErr := peer.RootHash()
		require.NoError(t, readErr)
		require.Equal(t, peerBeforeReplay, got)
		require.Equal(t, peerReplayJournal, peer.JournalLen())
		replayReadbacks++
	}
	_, _, _, err = c.register(exact)
	require.NoError(t, err)
	c.w.transactionBefore = nil
	c.w.transactionReadback = nil
	require.Equal(t, 1, replayReadbacks)
	require.NoError(t, c.executionError())
	replay := c.w.outcome()
	require.Len(t, replay, 2, "%q", replay)
	require.True(t, strings.HasPrefix(replay[0], "signalError|") && strings.HasSuffix(replay[0], "|DRWA registration refused"),
		"the consumed intent refuses the replay: %q", replay)
	require.Equal(t, "result|1000|DRWA registration refused|@"+hex.EncodeToString([]byte("user error")), replay[1])
	after := qualClaudeSP223Take(t, c, p)
	require.Equal(t, second.root, after.root, "the refused replay wrote nothing")
	require.Equal(t, second.phase, after.phase)
	require.Equal(t, second.receipt, after.receipt)
	require.Equal(t, second.intent, after.intent)
	require.Equal(t, second.journal, after.journal)
	require.Equal(t, drwaBuilders.U64(1), r.value("DRWA@registry@count"))
	t.Logf("CLAUDE_SP223 token %s; outcome %d lines; replay %q", token, len(withReceipt), replay)
}

// TA-SP2-23-1-1: every lease-bound operation name of the installed metachain
// (vm.IsDRWALeaseOperation), sent malformed in ONE V3 block after a real
// registration, is a defined, observable denial: the block executes, every
// transaction of its miniblock is processed, each gets a signalError and its
// value back, the System VM retains no execution failure, nothing is written
// (the committed root is unchanged) and the registration's bootstrap phase -
// the first consumer's binding - is unchanged. The first consumer itself
// (the activation, naming the registered token) is refused while its phase
// is PENDING.
func TestQualClaudeSP223EveryInstalledOperationHasAnObservableDenial(t *testing.T) {
	c := qualF6NewChain(t)
	c.sendIntent()
	r := c.r
	exact := c.move + qualF6LiveESDTGas + qualF6LiveESDTGas + c.carriers
	_, _, _, err := c.register(exact)
	require.NoError(t, err)
	token := qualClaudeSP223Token(t, c.w.outcome())
	p := qualClaudeSP223ExpectedPhase(r, token)
	before := qualClaudeSP223Take(t, c, p)
	require.Equal(t, p.phase, before.phase)

	functions := []string{vm.DRWARegistrationFunction, vm.DRWABootstrapIntentFunction, vm.DRWAActivationFunction,
		vm.DRWAAdmissionWithdrawalFunction, vm.DRWASetupSealFunction, vm.DRWASetupOpenFunction,
		vm.DRWAIntentCancellationFunction, vm.DRWAProgrammeEnrolmentFunction, vm.DRWAAdmissionDecisionFunction}
	hexToken := hex.EncodeToString([]byte(token))
	var hashes [][]byte
	for _, function := range functions {
		require.True(t, vm.IsDRWALeaseOperation(function), function)
		tx, txHash, receipt := c.original(r.key, r.issuer, r.nonce, big.NewInt(7), c.move+qualF6LiveESDTGas, function+"@"+hexToken+"@01@02")
		r.nonce++
		mb := c.pool(r.issuer, tx, txHash, receipt)
		hashes = append(hashes, mb.TxHashes[0])
	}
	// Read back after every existing transaction, while the block is still
	// executing. The final committed comparison below is retained.
	peer := c.w.node.peer
	peerRoot, err := peer.RootHash()
	require.NoError(t, err)
	peerRoot = bytes.Clone(peerRoot)
	peerJournal := peer.JournalLen()
	observed := 0
	var journalBefore int
	var destinationBefore []byte
	c.w.transactionBefore = func(tx *transaction.Transaction) {
		require.Equal(t, core.ESDTSCAddress, tx.RcvAddr)
		journalBefore = c.w.node.user.JournalLen()
		require.Equal(t, before.journal+observed, journalBefore)
		destinationBefore = qualR38SP223DestinationBytes(t, c.w.node.user)
	}
	c.w.transactionReadback = func(tx *transaction.Transaction) {
		require.Less(t, observed, len(hashes))
		raw, marshalErr := c.w.source.ProtoMarshalizer.Marshal(tx)
		require.NoError(t, marshalErr)
		require.Equal(t, hashes[observed], c.w.source.Hasher.Compute(string(raw)))
		qualR38SP223AssertPreserved(t, before, qualClaudeSP223Take(t, c, p), journalBefore, functions[observed])
		require.Equal(t, destinationBefore, qualR38SP223DestinationBytes(t, c.w.node.user), "%s: unchanged native receiver", functions[observed])
		got, readErr := peer.RootHash()
		require.NoError(t, readErr)
		require.Equal(t, peerRoot, got, functions[observed])
		require.Equal(t, peerJournal, peer.JournalLen(), functions[observed])
		observed++
	}
	header, headerHash := c.next()
	shard := c.w.shards.ComputeId(r.issuer)
	require.NoError(t, c.execute(header, headerHash, &block.MiniBlock{SenderShardID: shard, ReceiverShardID: core.MetachainShardId, Type: block.TxBlock, TxHashes: hashes}))
	c.w.transactionBefore = nil
	c.w.transactionReadback = nil
	require.Equal(t, len(functions), observed, "one immediate state observation per operation")
	require.NoError(t, c.executionError())
	seen := c.w.outcome()
	t.Logf("CLAUDE_SP223 denials %q", seen)
	signals, results := 0, 0
	for _, line := range seen {
		switch {
		case strings.HasPrefix(line, "signalError|"):
			signals++
		case strings.HasPrefix(line, "result|7|"):
			results++
		}
	}
	require.Equal(t, len(functions), signals, "one denial per operation: %q", seen)
	require.Equal(t, len(functions), results, "each operation's value comes back: %q", seen)
	// The defined denial of each operation, in the miniblock's order
	// (measured on this candidate): the registration owner's, the intent
	// ingress's value rule, and the lease-operation route's for the others.
	messages := map[string]string{vm.DRWARegistrationFunction: "DRWA registration refused",
		vm.DRWABootstrapIntentFunction: "DRWA bootstrap intent requires zero attached value"}
	for i, function := range functions {
		message, ok := messages[function]
		if !ok {
			message = "DRWA operation refused"
		}
		require.True(t, strings.HasSuffix(seen[i], "|"+message), "%s: %q", function, seen[i])
		require.Equal(t, "result|7|"+message+"|@"+hex.EncodeToString([]byte("user error")), seen[len(functions)+i], function)
	}
	after := qualClaudeSP223Take(t, c, p)
	require.Equal(t, before.root, after.root, "nothing is written")
	require.Equal(t, before.phase, after.phase, "the first consumer's phase is unchanged")
	require.Equal(t, before.receipt, after.receipt)
	require.Equal(t, before.intent, after.intent)
	require.Equal(t, before.journal, after.journal)
}

// TX-SP2-23-1-1, the T01 join: the bootstrap readiness phase the product's
// REGISTRATION TRANSACTION writes (nothing of it planted) is the phase the
// first consumer - the issuer's activation transaction - completes. The
// path is Lane H's (qualSP238HPathByTransaction) with Lane E's registrar
// form (qualSP238ERegisterByTransaction, its planted OPEN intent standing
// in for the intent transaction this path's node has no price for); the
// activation is qualSP238HActivationOver over that reached world with the
// registration's own issuer, nonce and authority sets. Asserted: the
// written binding equals the independently framed one; the activation
// completes exactly that phase (COMPLETE, every shard credited) and its
// binding is unchanged by the completion; the same activation again is a
// denial.
func TestQualClaudeSP223ActivationCompletesTheRegistrationWrittenPhase(t *testing.T) {
	family := core.SemiFungibleESDT
	var reg *qualSP238Registering
	var expected qualClaudeSP223Phase
	byTransaction := func(t *testing.T, lease *qualSP238HLease, shards []*qualSP222Shard, domain []byte) *qualSP238HRegistered {
		var capture *qualSP238Registering
		registered := qualClaudeSP223RegisterCapturing(family, &capture)(t, lease, shards, domain)
		reg = capture
		expected = qualClaudeSP223ExpectedPhase(reg, string(registered.token))
		require.Equal(t, expected.binding, registered.binding, "the registration wrote the independently framed binding")
		return registered
	}
	reached := qualSP238HPathByTransaction(t, byTransaction, family)
	require.NotNil(t, reg)
	status, bitmap := reached.phaseStatus()
	t.Logf("CLAUDE_SP223 written phase before activation: %s %x", status, bitmap)
	a := qualSP238HActivationOver(t, reached, reg.key, reg.issuer, reg.nonce, qualSP238HActivationMaterial{sets: reg.sets,
		scope: drwaBuilders.Scope(reg.domain, reg.owner, qualSP238Programme), programme: qualSP238Programme,
		closurePlan: reg.intent.ClosurePlan, hash: reg.hash}, family)

	// The first consumer binds the EXACT written phase: the same record with
	// an alternate predecessor in its binding (its record hash recomputed)
	// is refused - the ordinary denial, nothing written - and the written
	// bytes restored are activated below.
	meta := reached.lease.node.user
	written := a.value(meta, reached.registered.phaseKey)
	record := &batch.Batch{}
	require.NoError(t, (&marshal.GogoProtoMarshalizer{}).Unmarshal(record, written))
	require.Len(t, record.Data, 5)
	require.Equal(t, expected.binding, record.Data[0])
	changed := append([][]byte(nil), expected.fields...)
	changed[11] = reg.hash([]byte("unrelated predecessor observation"))
	alternate := drwaBuilders.Frame(changed...)
	plant := func(value []byte) []byte {
		account, err := meta.LoadAccount(core.SystemAccountAddress)
		require.NoError(t, err)
		require.NoError(t, account.(state.UserAccountHandler).SaveKeyValue(reached.registered.phaseKey, value))
		require.NoError(t, meta.SaveAccount(account))
		root, err := meta.Commit()
		require.NoError(t, err)
		return root
	}
	before := plant(drwaBuilders.Frame(alternate, record.Data[1], record.Data[2], record.Data[3],
		reg.hash(drwaBuilders.Frame(alternate, record.Data[2], record.Data[3]))))
	before = bytes.Clone(before)
	journal := meta.JournalLen()
	destinationBefore := qualR38SP223DestinationBytes(t, meta)
	phaseBefore := bytes.Clone(a.value(meta, reached.registered.phaseKey))
	receiptBefore := bytes.Clone(reg.value(expected.receiptKey))
	intentBefore := bytes.Clone(reg.value(expected.intent))
	last, err, outcome := a.send()
	require.NoError(t, err)
	require.Equal(t, 0, last)
	require.Len(t, outcome, 1)
	require.True(t, strings.HasPrefix(outcome[0], "signalError|") && strings.HasSuffix(outcome[0], "|DRWA operation refused"), "%q", outcome)
	require.NoError(t, reached.lease.node.system.(interface{ DRWAExecutionError() error }).DRWAExecutionError())
	immediate, err := meta.RootHash()
	require.NoError(t, err)
	require.Equal(t, before, immediate, "root before commit")
	assert.Equal(t, journal+1, meta.JournalLen(), "exactly one native destination journal entry before commit")
	require.Equal(t, destinationBefore, qualR38SP223DestinationBytes(t, meta), "unchanged native receiver")
	require.Equal(t, phaseBefore, a.value(meta, reached.registered.phaseKey))
	require.Equal(t, receiptBefore, reg.value(expected.receiptKey))
	require.Equal(t, intentBefore, reg.value(expected.intent))
	after, err := meta.Commit()
	require.NoError(t, err)
	require.Equal(t, before, after, "the refused first consumer wrote nothing")
	require.Equal(t, journal, meta.JournalLen(), "journal cleared at commit")
	plant(written)
	require.Equal(t, written, a.value(meta, reached.registered.phaseKey))

	a.activateAndReplicate()
	status, bitmap = reached.phaseStatus()
	require.Equal(t, "COMPLETE", status)
	require.Equal(t, []byte{7}, bitmap)
	fields := &batch.Batch{}
	require.NoError(t, (&marshal.GogoProtoMarshalizer{}).Unmarshal(fields, reg.value(expected.phaseKey)))
	require.GreaterOrEqual(t, len(fields.Data), 2)
	require.Equal(t, expected.binding, fields.Data[0], "the completed record is the registration-written binding")
	require.Equal(t, []byte("COMPLETE"), fields.Data[1])
	require.Equal(t, expected.receipt, reg.value(expected.receiptKey), "the creation receipt record is unchanged")
}

// qualClaudeSP223RegisterCapturing is qualSP238ERegisterByTransaction's
// registration (the same plants, header evaluation and transaction; its file
// untouched), exposing the registering state for the activation after it.
func qualClaudeSP223RegisterCapturing(family string, capture **qualSP238Registering) qualSP238HRegisteringByTransaction {
	return func(t *testing.T, lease *qualSP238HLease, _ []*qualSP222Shard, domain []byte) *qualSP238HRegistered {
		t.Helper()
		r := &qualSP238Registering{t: t, w: lease}
		*capture = r
		qualSP238RegisteringOn(t, r, domain, family, true)
		account, err := lease.node.user.LoadAccount(core.SystemAccountAddress)
		require.NoError(t, err)
		system := account.(state.UserAccountHandler)
		intentKey := []byte(core.ProtectedKeyPrefix + "DRWA@registration@intent@" + string(r.intentID))
		intentRecord := drwaBuilders.Frame(r.body, []byte("OPEN"), nil)
		require.NoError(t, system.SaveKeyValue(intentKey, intentRecord))
		budgetKey := []byte(core.ProtectedKeyPrefix + "DRWA@scopedAdmission@budget")
		budget, _, err := system.RetrieveValue(budgetKey)
		require.NoError(t, err)
		require.Len(t, budget, 32)
		budget = append([]byte{}, budget...)
		binary.BigEndian.PutUint64(budget, binary.BigEndian.Uint64(budget)+1)
		binary.BigEndian.PutUint64(budget[8:], binary.BigEndian.Uint64(budget[8:])+uint64(len(intentKey)+len(intentRecord)))
		require.NoError(t, system.SaveKeyValue(budgetKey, budget))
		require.NoError(t, lease.node.user.SaveAccount(system))
		header := &block.MetaBlockV3{Nonce: 50, Round: 500, Epoch: 12, TimestampMs: qualSP238BlockTime, ChainID: []byte("unit-chain")}
		_, end, err := qualSP224Evaluate(t, lease.node.hook, header)
		require.NoError(t, err)
		last, err, seen := r.send(1000, r.registrationCall())
		end()
		require.NoError(t, err)
		require.Equal(t, 0, last)
		token := qualClaudeSP223Token(t, seen)
		p := qualClaudeSP223ExpectedPhase(r, token)
		phase := r.value(p.phaseKey)
		require.Equal(t, p.phase, phase, "the registration transaction wrote the bootstrap phase")
		require.Equal(t, drwaBuilders.Frame(r.body, []byte("CONSUMED"), []byte(token)), r.value(p.intent))
		return &qualSP238HRegistered{intentID: r.intentID, digest: r.digest, body: r.body, binding: p.binding,
			phaseKey: []byte(core.ProtectedKeyPrefix + p.phaseKey), token: []byte(token),
			setBody: r.sets[1].Body, setHash: r.sets[1].BodyHash, keys: r.sets[1].Keys}
	}
}

// O-3 recovery, D17/IA-07: a registration proposal reverted and REPLACED by
// a different block at the same nonce (an ordinary ESDT issue) leaves
// nothing of the registration in the replacing block's committed outcome:
// no classification on the node's execution candidate or its published
// read-only view, no withheld shard effect, no bootstrap phase or receipt
// record, the intent OPEN; and the ordinary issue is executed as ordinary.
// Afterwards the same registration in a later block succeeds and writes the
// independently framed phase.
func TestQualClaudeSP223RevertedRegistrationIsAbsentFromTheReplacingBlock(t *testing.T) {
	c := qualF6NewChain(t)
	c.sendIntent()
	r := c.r
	exact := c.move + qualF6LiveESDTGas + qualF6LiveESDTGas + c.carriers
	tx, txHash, receipt := c.original(r.key, r.issuer, r.nonce, big.NewInt(1000), exact, r.registrationCall())
	header, headerHash := c.next()
	miniBlock := c.pool(r.issuer, tx, txHash, receipt)
	_, err := c.blocks.ProcessBlockProposal(header, headerHash, &block.Body{MiniBlocks: []*block.MiniBlock{miniBlock}})
	require.NoError(t, err)
	token := qualClaudeSP223Token(t, c.w.outcome())
	p := qualClaudeSP223ExpectedPhase(r, token)
	require.Equal(t, p.phase, r.value(p.phaseKey))
	require.NoError(t, c.blocks.RevertBlockProposalState())

	// The replacing block: same nonce, another round, an ordinary issue.
	require.NoError(t, c.ordinaryIssue("ORDY"))
	require.NoError(t, c.executionError())
	ordinary := ""
	for _, line := range c.w.outcome() {
		require.False(t, strings.HasPrefix(line, "signalError|"), "%q", line)
		if strings.HasPrefix(line, "upgradeProperties|") {
			ordinary = strings.Split(line, "|")[1]
		}
	}
	require.Regexp(t, "^ORDY-[0-9a-f]{6}$", ordinary)
	require.Equal(t, header.Nonce, c.nonce, "the replacing block took the reverted proposal's nonce")
	regulated, err := c.w.node.owner.ClassifyToken([]byte(token))
	require.NoError(t, err)
	require.False(t, regulated, "the replacing block's candidate does not hold the reverted registration")
	regulated, err = c.w.node.owner.ClassifyToken([]byte(ordinary))
	require.NoError(t, err)
	require.False(t, regulated, "the ordinary token is ordinary")
	view := c.w.node.owner.ReadOnlyClassifier(c.w.node.user, c.w.node.peer)
	regulated, err = view.ClassifyToken([]byte(token))
	require.NoError(t, err)
	require.False(t, regulated, "the published committed membership does not hold it")
	_, withheld, err := c.w.owners.DRWARegistrationEffects().Withheld([]byte(token))
	require.ErrorIs(t, err, drwa.ErrRegistrationEffects, "no withheld-effect record of the reverted registration")
	require.Empty(t, withheld)
	require.Empty(t, r.value(p.phaseKey))
	require.Empty(t, r.value(p.receiptKey))
	require.Equal(t, drwaBuilders.Frame(r.body, []byte("OPEN"), nil), r.value(p.intent))
	require.Equal(t, drwaBuilders.U64(0), r.value("DRWA@registry@count"))
	require.Empty(t, c.esdtRecord(token), "no native token record of the reverted registration")

	// The registration in a later block.
	r.nonce++
	_, _, _, err = c.register(exact)
	require.NoError(t, err)
	require.NoError(t, c.executionError())
	again := qualClaudeSP223Token(t, c.w.outcome())
	q := qualClaudeSP223ExpectedPhase(r, again)
	require.Equal(t, q.phase, r.value(q.phaseKey))
	require.Equal(t, q.receipt, r.value(q.receiptKey))
	regulated, err = c.w.node.owner.ClassifyToken([]byte(again))
	require.NoError(t, err)
	require.True(t, regulated)
	t.Logf("CLAUDE_SP223 reverted %s, replaced by %s, registered later as %s", token, ordinary, again)
}

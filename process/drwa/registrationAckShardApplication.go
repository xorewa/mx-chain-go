package drwa

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	logger "github.com/multiversx/mx-chain-logger-go"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

var registrationApplicationLog = logger.GetOrCreate("process/drwa/registrationApplication")

type registrationFreshApplication struct {
	effectID, key, value []byte
}

type registrationApplicationPaths interface {
	ReadRegistrationApplicationPaths([]byte, int) ([]byte, [][]byte, [][]byte, error)
}

// registrationAckShardApplication observes only the original native writer's
// fresh branch within one native execution. It retains the exact pending
// native paths before the account commit. Neither that copy nor the later
// root confirmation is a canonical result or an ACK.
type registrationAckShardApplication struct {
	mu          sync.Mutex
	owner       *FinalityImport
	destination *AdminEffectFunction
	retention   RegistrationAckSourceRetention
	paths       registrationApplicationPaths
	authorize   func() error
	final       state.BlockInfoProvider
	local       *registrationLocalSource
	terminal    *RegistrationAckShardTerminalObserver
	executing   []byte
	pendingRoot []byte
	prepared    bool
	items       []registrationFreshApplication
	used        int
	failed      bool
	// writerPublished is the final-block nonce this node's native writer had
	// published at its last publication (shardblock.go CommitBlock: the
	// final tuple is set in updateState before saveExecutedData writes the
	// execution results it names; the publication follows that write).
	writerPublished atomic.Uint64
}

// ErrRegistrationAckSourceUnpublished is the refusal for an admission record
// the operator has not published in the original release view. Returned by
// BindNativeApplicationRetention, it names an ordinary or readiness package,
// or a role whose published grant names an earlier process: no private
// native source exists for this process, so nothing is bound.
var ErrRegistrationAckSourceUnpublished = fmt.Errorf("%w: admission record not published", ErrRegistrationAckUnavailable)

// BindNativeApplicationRetention binds the actual source application and its local journal.
// Called by the original classified shard factory, before execution begins.
func (s *RegistrationAckShardSelection) BindNativeApplicationRetention(database string) error {
	if s == nil || database == "" {
		return ErrRegistrationAckUnavailable
	}
	// An ordinary or readiness package never admits the private source in
	// this process, and a lifecycle package never re-issues the grant of a
	// role restarted as a new process, so its authorization would refuse
	// every use: a bound application would fail the native commit of each
	// block carrying a registration application. Bind nothing; the observer
	// then executes and commits exactly as a validator, and activation
	// stays denied.
	local := &registrationLocalSource{database: database}
	if registrationSourceUnpublished() || (s.owner != nil && local.registrationGrantElsewhere(s.owner.SelfShardID())) {
		return ErrRegistrationAckSourceUnpublished
	}
	if err := s.bindNativeApplicationRetention(func() error {
		return local.authorizeOwningShard(s.owner.SelfShardID())
	}); err != nil {
		return err
	}
	s.owner.registrationApplication.local = local
	return nil
}

func (s *RegistrationAckShardSelection) bindNativeApplicationRetention(authorize func() error) error {
	if authorize == nil || s == nil || s.destination == nil || s.owner == nil || s.owner.registrationApplication != nil ||
		s.destination.registrationApplication != nil || s.owner.args.RecipientEvidenceBytes <= 0 ||
		s.owner.args.RecipientProofTrieDepth == 0 || check.IfNil(s.owner.args.RecipientProofFlags) {
		return ErrRegistrationAckUnavailable
	}
	retention, ok := s.owner.args.Source.(RegistrationAckSourceRetention)
	if !ok || retention == nil {
		return ErrRegistrationAckUnavailable
	}
	paths, ok := s.owner.args.Accounts.(registrationApplicationPaths)
	if !ok {
		return ErrRegistrationAckUnavailable
	}
	c := &registrationAckShardApplication{owner: s.owner, destination: s.destination, retention: retention, paths: paths, authorize: authorize, final: s.final}
	s.owner.registrationApplication, s.destination.registrationApplication = c, c
	return nil
}

func isRegistrationAppliedEnvelope(e adminEffectEnvelope, shard uint32) bool {
	registrationFunction := string(e.discriminator) == core.ESDTSetTokenType || string(e.discriminator) == vmcommon.BuiltInFunctionESDTUnSetBurnRoleForAll
	return registrationFunction && e.targetShard == shard && bytes.Equal(e.targetKey, core.SystemAccountAddress) &&
		string(e.operation) == registrationReadinessOperation && string(e.binding) == registrationGenesisBinding &&
		e.cebEpoch == registrationGenesisEpoch && len(e.actionID) == 0 && len(e.planDigest) == 0 && len(e.planStep) == 0
}

func (f *AdminEffectFunction) observeFreshRegistrationApplication(e adminEffectEnvelope, key, value []byte) {
	if f.registrationApplication == nil || !isRegistrationAppliedEnvelope(e, f.args.Shard) {
		return
	}
	c := f.registrationApplication
	hash, _, _, err := c.owner.ExecutingBlock()
	c.mu.Lock()
	defer c.mu.Unlock()
	if err != nil || c.failed {
		c.failed = true
		return
	}
	if len(c.executing) == 0 {
		c.executing = bytes.Clone(hash)
	}
	if !bytes.Equal(c.executing, hash) {
		c.failed = true
		return
	}
	for _, old := range c.items {
		if bytes.Equal(old.key, key) {
			// A rolled-back transaction and a later genuine fresh application
			// in the same S are one possible origin, never two.
			c.failed = !bytes.Equal(old.value, value)
			return
		}
	}
	limit := c.owner.args.RecipientEvidenceBytes
	if len(c.items) >= c.owner.maxItems || len(key) > limit-c.used || len(value) > limit-c.used-len(key) || len(e.effectID) > limit-c.used-len(key)-len(value) {
		c.failed = true
		return
	}
	c.used += len(key) + len(value) + len(e.effectID)
	c.items = append(c.items, registrationFreshApplication{effectID: bytes.Clone(e.effectID), key: bytes.Clone(key), value: bytes.Clone(value)})
}

func (c *registrationAckShardApplication) reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.executing, c.pendingRoot, c.items, c.used, c.failed, c.prepared = nil, nil, nil, 0, false, false
}

// prepare is called on the original native execution thread before any
// account store commit. A local retention failure is not an admission;
// the owning observer cannot complete this native commit without the hold.
func (c *registrationAckShardApplication) prepare(header data.HeaderHandler, hash []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.items) == 0 && !c.failed {
		return nil
	}
	c.prepared = false
	if c.failed {
		return ErrRegistrationAckUnavailable
	}
	if err := c.authorize(); err != nil {
		return keepNodeLocalFault(err, ErrRegistrationAckUnavailable)
	}
	if !bytes.Equal(c.executing, hash) ||
		check.IfNil(header) || header.GetShardID() != c.owner.SelfShardID() ||
		c.owner.args.Activation(header.GetEpoch(), header.GetRound()) != nil ||
		c.owner.reader.integrity.Verify(header) != nil {
		return ErrRegistrationAckUnavailable
	}
	raw, err := c.owner.args.Marshaller.Marshal(header)
	if err != nil || !bytes.Equal(c.owner.args.Hasher.Compute(string(raw)), hash) {
		return ErrRegistrationAckUnavailable
	}
	root, err := c.owner.args.Accounts.RootHash()
	if err != nil {
		return keepNodeLocalFault(err, ErrRegistrationAckUnavailable)
	} else if len(root) != c.owner.args.Hasher.Size() || (len(c.pendingRoot) != 0 && !bytes.Equal(c.pendingRoot, root)) {
		return ErrRegistrationAckUnavailable
	}
	// Keep the originally selected root fixed across any local journal
	// retry, including a partial hold of multiple fresh items.
	c.pendingRoot = bytes.Clone(root)
	for _, item := range c.items {
		if err = c.holdPendingItem(header, hash, raw, root, item); err != nil {
			return c.holdFault(header, err)
		}
	}
	after, err := c.owner.args.Accounts.RootHash()
	if err != nil {
		return keepNodeLocalFault(err, ErrRegistrationAckUnavailable)
	} else if !bytes.Equal(after, root) {
		return ErrRegistrationAckUnavailable
	}
	if err = c.authorize(); err != nil {
		return keepNodeLocalFault(err, ErrRegistrationAckUnavailable)
	}
	c.prepared = true
	return nil
}

// commit confirms the actual account commit against the already-durable
// pending root. It never creates a late hold or releases a pending one.
// After restart the independent native settlement must verify the retained
// paths and exact execution result before the source can become settled.
func (c *registrationAckShardApplication) commit(header data.HeaderHandler, hash []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.items) == 0 && !c.failed {
		return nil
	}
	if c.failed {
		return ErrRegistrationAckUnavailable
	}
	if err := c.authorize(); err != nil {
		return keepNodeLocalFault(err, ErrRegistrationAckUnavailable)
	}
	if !bytes.Equal(c.executing, hash) ||
		check.IfNil(header) || header.GetShardID() != c.owner.SelfShardID() ||
		!c.prepared || len(c.pendingRoot) != c.owner.args.Hasher.Size() || c.owner.args.Accounts.JournalLen() != 0 {
		return ErrRegistrationAckUnavailable
	}
	raw, err := c.owner.args.Marshaller.Marshal(header)
	if err != nil || !bytes.Equal(c.owner.args.Hasher.Compute(string(raw)), hash) {
		return ErrRegistrationAckUnavailable
	}
	root, err := c.owner.args.Accounts.RootHash()
	if err != nil {
		return keepNodeLocalFault(err, ErrRegistrationAckUnavailable)
	} else if !bytes.Equal(root, c.pendingRoot) {
		return ErrRegistrationAckUnavailable
	}
	return nil
}

// ErrRegistrationAckHoldOverEvidence: the authenticated pending path (the
// same nodes the pre-read verified) exceeds the evidence frame a completion
// can carry, so the hold is refused (EXT-6). It stays ErrRegistrationAckUnavailable.
var ErrRegistrationAckHoldOverEvidence = fmt.Errorf("%w: registration source path exceeds the evidence frame", ErrRegistrationAckUnavailable)

func registrationProofBytes(proofs ...[][]byte) int {
	total := 0
	for _, proof := range proofs {
		for _, node := range proof {
			total += len(node)
		}
	}
	return total
}

// registrationAckHoldFaultRecorder is the original retention owner's
// classification of a failed hold (capacity, confined fault, other).
// The error is a *process.DRWANativeWindowFault naming this block.
type registrationAckHoldFaultRecorder interface {
	RecordRegistrationAckHoldFault(error) error
}

// holdFault keeps the existing refusal unless the retention owner accepts
// the failure as capacity or a durably recorded confined fault. The hold
// writes only node-local evidence, so the native commit then continues and
// this execution's registrations stay unheld (commit reports unavailable).
func (c *registrationAckShardApplication) holdFault(header data.HeaderHandler, err error) error {
	recorder, ok := c.retention.(registrationAckHoldFaultRecorder)
	if !ok || check.IfNil(header) {
		return err
	}
	fault := &process.DRWANativeWindowFault{Operation: "hold registration ACK source", SelfShard: header.GetShardID(),
		HeaderShard: header.GetShardID(), Epoch: header.GetEpoch(), Round: header.GetRound(), Nonce: header.GetNonce(), Err: err}
	if recordErr := recorder.RecordRegistrationAckHoldFault(fault); recordErr != nil {
		return keepNodeLocalFault(recordErr, err)
	}
	c.failed = true
	return nil
}

func (c *registrationAckShardApplication) holdPendingItem(header data.HeaderHandler, hash, raw, root []byte, item registrationFreshApplication) error {
	carrier, key, err := c.destination.appliedLegKey(item.effectID)
	if err != nil || !bytes.Equal(key, item.key) {
		return ErrRegistrationAckUnavailable
	}
	e, err := carrier.decode(item.value)
	if err != nil || !bytes.Equal(e.effectID, item.effectID) || !isRegistrationAppliedEnvelope(e, header.GetShardID()) {
		return ErrRegistrationAckUnavailable
	}
	// Re-read the native pending item, as opposed to the prior
	// notification, so an individual later-rolled-back call cannot pin.
	value, err := carrier.readApplied(key)
	if err != nil {
		return err
	}
	if len(value) == 0 {
		return nil
	}
	if !bytes.Equal(value, item.value) {
		return ErrRegistrationAckUnavailable
	}
	flags := &recipientSourceEpochFlags{EnableEpochsHandler: c.owner.args.RecipientProofFlags, epoch: header.GetEpoch()}
	reader, err := NewResultAccountReader(ArgsResultAccountReader{StorageManager: &convergenceProofCache{nodes: make(map[string][]byte)}, Marshaller: c.owner.args.Marshaller, Hasher: c.owner.args.Hasher, EnableEpochsHandler: flags, MaxTrieLevelInMemory: c.owner.args.RecipientProofTrieDepth})
	if err != nil {
		return err
	}
	pendingRoot, accountProof, dataProof, err := c.paths.ReadRegistrationApplicationPaths(key, c.owner.nativeRecordBytes())
	if err != nil || !bytes.Equal(pendingRoot, root) {
		return keepNodeLocalFault(err, ErrRegistrationAckUnavailable)
	}
	w := AccountItemWitness{AccountProof: accountProof, DataProof: dataProof}
	actual, err := reader.readFrom(func(AccountItemWitness) ([]byte, interface{}, error) { return root, nil, nil }, core.SystemAccountAddress, key, w, c.owner.nativeRecordBytes())
	if err != nil || !bytes.Equal(actual, item.value) {
		return keepNodeLocalFault(err, ErrRegistrationAckUnavailable)
	}
	selected := selectedRegistrationAck{key: key, expected: item.value}
	source, err := readRegistrationProofPath(reader, selected, nativeRegistrationAppliedSource{hash: hash, nonce: header.GetNonce()}, root, c.owner.args.RecipientEvidenceBytes)
	if err != nil {
		if registrationProofBytes(accountProof, dataProof) > c.owner.args.RecipientEvidenceBytes {
			return fmt.Errorf("%w: %w", ErrRegistrationAckHoldOverEvidence, err)
		}
		return err
	}
	outcome, err := registrationAppliedHistoryCommitment(c.destination.codec, e.effectID, e.openCommitment, e.targetShard, e.targetShard, hash, key, item.value)
	if err != nil {
		return err
	}
	ref := RegistrationAckReferenceSnapshot{Consumer: bytes.Clone(e.legID), Token: bytes.Clone(e.tokenID), Effect: bytes.Clone(e.effectID), Outcome: outcome, Leg: e.targetShard, Shard: e.targetShard}
	refs, err := c.retention.RegistrationAckReferences()
	if err != nil {
		return err
	}
	for _, old := range refs {
		if bytes.Equal(old.Consumer, ref.Consumer) && !bytes.Equal(old.Outcome, ref.Outcome) {
			return ErrRegistrationAckUnavailable
		}
	}
	after, err := c.owner.args.Accounts.RootHash()
	if err != nil {
		return keepNodeLocalFault(err, ErrRegistrationAckUnavailable)
	} else if !bytes.Equal(after, root) || c.owner.args.Accounts.JournalLen() == 0 {
		return ErrRegistrationAckUnavailable
	}
	if err = c.authorize(); err != nil {
		return keepNodeLocalFault(err, ErrRegistrationAckUnavailable)
	}
	records := []RegistrationAckRecordSnapshot{{Unit: dataRetriever.BlockHeaderUnit, Shard: e.targetShard, Epoch: header.GetEpoch(), Hash: hash, Record: raw}}
	records = append(records, registrationSourceNodeRecords(c.owner, e.targetShard, header.GetEpoch(), source)...)
	return c.retention.RetainRegistrationAck(&RegistrationAckRetainedSelection{reference: ref, records: records})
}

// ObserveRegistrationApplicationSettlement is called only by the native shard
// settlement owner. It preserves the existing selected execution record; it
// does not decide canonical R1 or publish an ACK.
func (f *FinalityImport) ObserveRegistrationApplicationSettlement(results []data.BaseExecutionResultHandler) error {
	if f.registrationApplication == nil {
		return nil
	}
	c := f.registrationApplication
	err := c.reconcile(results, true)
	c.mu.Lock()
	terminal := c.terminal
	c.mu.Unlock()
	if err == nil && terminal != nil {
		terminal.notify()
	}
	return err
}

// ObserveRegistrationApplicationWriterPublication schedules the existing
// local finalized-state reconciliation after the native writer publishes.
// Publication is only a wake-up; it neither selects nor settles a result.
func (f *FinalityImport) ObserveRegistrationApplicationWriterPublication() {
	if f.registrationApplication == nil {
		return
	}
	c := f.registrationApplication
	// Every execution result named by this final tuple, or by an earlier
	// one, is now written by this node's writer.
	if !check.IfNil(c.final) {
		if info := c.final.GetBlockInfo(); !check.IfNil(info) {
			for published := c.writerPublished.Load(); info.GetNonce() > published; published = c.writerPublished.Load() {
				if c.writerPublished.CompareAndSwap(published, info.GetNonce()) {
					break
				}
			}
		}
	}
	c.mu.Lock()
	terminal := c.terminal
	c.mu.Unlock()
	if terminal != nil {
		terminal.notify()
	}
}

// RegistrationApplicationWriterPublished is the final-block nonce at this
// node's last native writer publication (0 before the first one since this
// start). A writer record named by a final tuple above it can still be in
// the writer's flight: its absence is pending work, not a fault.
func (f *FinalityImport) RegistrationApplicationWriterPublished() uint64 {
	if f == nil || f.registrationApplication == nil {
		return 0
	}
	return f.registrationApplication.writerPublished.Load()
}

// registrationAckWriterRecordFault classes a failed read of this node's own
// execution-result writer record named by the final tuple at nonce. The
// final tuple is published before its records are written (shardblock.go
// CommitBlock: updateState sets it, saveExecutedData then writes the
// results), so a record that is not held while the tuple is above the last
// publication may still be in flight: pending, retried at the next wake
// (every publication wakes the observer). At or below the last publication
// the writer has written it; then, and for every other store error, the
// read is this node's own record fault (node-local, cause kept). A nil
// published owner keeps the record fault: no writer is in flight for it.
func registrationAckWriterRecordFault(kind string, nonce uint64, published func() uint64, err error) error {
	if RegistrationAckWriterInFlight(nonce, published, err) {
		return nativeWorkPending(errors.Join(ErrFinalityImport, err))
	}
	return vm.DRWALocalRecordFault(kind, ErrFinalityImport, err)
}

// RegistrationAckWriterInFlight reports a writer-record read that found no
// record while the final tuple naming it (nonce) is above this node's last
// writer publication: the record may still be in the writer's flight.
func RegistrationAckWriterInFlight(nonce uint64, published func() uint64, err error) bool {
	return nativeHistoryNotHeld(err) && published != nil && nonce > published()
}

// ObserveRegistrationApplicationDismissal follows the original execution
// tracker's dismissed batches, not an external request or timeout.
func (f *FinalityImport) ObserveRegistrationApplicationDismissal(results []data.BaseExecutionResultHandler) error {
	if f.registrationApplication == nil {
		return nil
	}
	return f.registrationApplication.reconcile(results, false)
}

// registrationAckFinalizedHistorySource belongs to the same original local
// native retention source, never an operator or external historical selector.
// It selects the exact held origin from its own journal and current native
// finalized chain. The consumer still verifies retained path and LEG.
type registrationAckFinalizedHistorySource interface {
	ReadFinalizedRegistrationResult(context.Context, RegistrationAckReferenceSnapshot) (common.BlockInfo, data.BaseExecutionResultHandler, error)
}

// reconcileCurrentApplicationSettlement is the restart observation of the
// actual retained native finalized tuple. An older pending result requires
// the independent selected native finalized history of the same local owner;
// absent or dismissed results are never inferred from missing state.
func (c *registrationAckShardApplication) reconcileCurrentApplicationSettlement(ctx context.Context) error {
	if c == nil || ctx == nil || ctx.Err() != nil || c.authorize == nil {
		return ErrRegistrationAckUnavailable
	}
	if err := c.authorize(); err != nil {
		return keepNodeLocalFault(err, ErrRegistrationAckUnavailable)
	}
	refs, err := c.retention.RegistrationAckReferences()
	if err != nil || len(refs) == 0 {
		return err
	}
	size := c.owner.args.Hasher.Size()
	before, records, err := registrationAckCommittedRecordsRead(c.owner, c.final, size, c.recordReads())
	if err != nil {
		return err
	}
	result, err := process.UnmarshalShardExecutionResult(c.owner.args.Marshaller, records[1].Record)
	if err != nil || check.IfNil(result) {
		return ErrRegistrationAckUnavailable
	}
	current := func() error {
		after, err := registrationAckSnapshot(c.final, size)
		if err != nil || !before.Equal(after) || ctx.Err() != nil {
			return keepNodeLocalFault(err, ErrRegistrationAckUnavailable)
		}
		if err = c.authorize(); err != nil {
			return keepNodeLocalFault(err, ErrRegistrationAckUnavailable)
		}
		return nil
	}
	if err = c.reconcileWithCurrent([]data.BaseExecutionResultHandler{result}, true, current); err != nil {
		return err
	}
	history, ok := c.retention.(registrationAckFinalizedHistorySource)
	if !ok {
		return nil // older references remain pending without this native source
	}
	var firstErr error
	for _, ref := range refs {
		if err = current(); err != nil {
			return err
		}
		records, err := c.retention.RegistrationAckSourceRecords(ref)
		if err == nil {
			settled := false
			for _, record := range records {
				if record.Unit == dataRetriever.ExecutionResultsUnit {
					settled = true
					break
				}
			}
			if settled {
				continue
			}
			anchor, historical, readErr := history.ReadFinalizedRegistrationResult(ctx, ref)
			switch {
			case readErr != nil:
				// Keep the reader's source class (node-local stop,
				// pending retry); only a refusal is unavailable.
				err = keepNodeLocalFault(readErr, ErrRegistrationAckUnavailable)
			case check.IfNil(anchor) || !before.Equal(anchor) || check.IfNil(historical):
				err = ErrRegistrationAckUnavailable
			default:
				err = c.reconcileWithCurrent([]data.BaseExecutionResultHandler{historical}, true, current)
			}
		}
		firstErr = registrationAckWorseOutcome(firstErr, err)
	}
	return firstErr
}

// recordReads classes the observer's reads of this node's own committed
// records against its own writer publication.
func (c *registrationAckShardApplication) recordReads() *registrationAckRecordReads {
	return &registrationAckRecordReads{published: c.writerPublished.Load}
}

// registrationAckWorseOutcome keeps the first error of the most severe class
// across independent references: a node-local fault over pending work over a
// refusal, so a later reference's stop or retry class is never hidden behind
// an earlier reference's unavailable result.
func registrationAckWorseOutcome(first, err error) error {
	if err == nil {
		return first
	}
	if first == nil {
		return err
	}
	rank := func(e error) int {
		switch vm.ClassOfDRWAError(e) {
		case vm.DRWANodeLocal:
			return 2
		case vm.DRWAPending:
			return 1
		}
		return 0
	}
	if rank(err) > rank(first) {
		return err
	}
	return first
}

func (c *registrationAckShardApplication) reconcile(results []data.BaseExecutionResultHandler, settled bool) error {
	return c.reconcileWithCurrent(results, settled, nil)
}

func (c *registrationAckShardApplication) reconcileWithCurrent(results []data.BaseExecutionResultHandler, settled bool, current func() error) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	refs, err := c.retention.RegistrationAckReferences()
	if err != nil || len(refs) == 0 {
		return err
	}
	if err = c.authorize(); err != nil {
		return err
	}
	for _, ref := range refs {
		if ref.Shard != c.owner.SelfShardID() {
			return ErrRegistrationAckUnavailable
		}
		records, err := c.retention.RegistrationAckSourceRecords(ref)
		if err != nil {
			return err
		}
		for _, result := range results {
			if check.IfNil(result) {
				return ErrRegistrationAckUnavailable
			}
			origin, root, priorResult := false, false, false
			for _, record := range records {
				if record.Unit == dataRetriever.UserAccountsUnit && bytes.Equal(record.Hash, result.GetRootHash()) {
					root = true
				}
				if bytes.Equal(record.Hash, result.GetHeaderHash()) {
					switch record.Unit {
					case dataRetriever.BlockHeaderUnit:
						h, err := process.UnmarshalShardHeaderV3(c.owner.args.Marshaller, record.Record)
						if err != nil || h.GetShardID() != ref.Shard || h.GetNonce() != result.GetHeaderNonce() ||
							h.GetEpoch() != result.GetHeaderEpoch() || h.GetRound() != result.GetHeaderRound() ||
							!bytes.Equal(c.owner.args.Hasher.Compute(string(record.Record)), record.Hash) {
							return ErrRegistrationAckUnavailable
						}
						origin = true
					case dataRetriever.ExecutionResultsUnit:
						priorResult = true
					}
				}
			}
			if !origin {
				continue
			}
			if !root {
				return ErrRegistrationAckUnavailable
			}
			if err = c.verifyApplicationRoot(ref, result, records); err != nil {
				return err
			}
			if err = c.authorize(); err != nil {
				return err
			}
			if settled {
				raw, err := c.owner.args.Marshaller.Marshal(result)
				if err != nil {
					return err
				}
				if current != nil {
					if err = current(); err != nil {
						return err
					}
				}
				if err = c.retention.RetainRegistrationAck(&RegistrationAckRetainedSelection{reference: ref, records: []RegistrationAckRecordSnapshot{
					{Unit: dataRetriever.ExecutionResultsUnit, Shard: ref.Shard, Epoch: result.GetHeaderEpoch(), Hash: result.GetHeaderHash(), Record: raw},
				}}); err != nil {
					return err
				}
				continue
			}
			if priorResult {
				return ErrRegistrationAckUnavailable
			}
			owner, ok := c.retention.(registrationAckApplicationRetention)
			if !ok {
				return ErrRegistrationAckUnavailable
			}
			if err = owner.DismissRegistrationAckApplication(&RegistrationAckDismissedApplication{reference: ref, hash: bytes.Clone(result.GetHeaderHash())}); err != nil {
				return err
			}
		}
	}
	return nil
}

// verifyApplicationRoot reopens only the already-held native source paths,
// including across restart. The exact immutable LEG and original outcome
// must match the native execution result, not merely one retained node hash.
func (c *registrationAckShardApplication) verifyApplicationRoot(ref RegistrationAckReferenceSnapshot, result data.BaseExecutionResultHandler, records []RegistrationAckRecordSnapshot) error {
	flags := &recipientSourceEpochFlags{EnableEpochsHandler: c.owner.args.RecipientProofFlags, epoch: result.GetHeaderEpoch()}
	cache := &convergenceProofCache{nodes: make(map[string][]byte)}
	reader, err := NewResultAccountReader(ArgsResultAccountReader{StorageManager: cache, Marshaller: c.owner.args.Marshaller, Hasher: c.owner.args.Hasher, EnableEpochsHandler: flags, MaxTrieLevelInMemory: c.owner.args.RecipientProofTrieDepth})
	if err != nil {
		return err
	}
	limit := c.owner.nativeRecordBytes()
	remaining := limit
	for _, rec := range records {
		if rec.Unit != dataRetriever.UserAccountsUnit {
			continue
		}
		if rec.Shard != ref.Shard || len(rec.Record) == 0 || len(rec.Record) > remaining ||
			!bytes.Equal(c.owner.args.Hasher.Compute(string(rec.Record)), rec.Hash) {
			return ErrRegistrationAckUnavailable
		}
		remaining -= len(rec.Record)
		if err = cache.Put(rec.Hash, rec.Record); err != nil {
			return err
		}
	}
	carrier, key, err := c.destination.appliedLegKey(ref.Effect)
	if err != nil {
		return err
	}
	root := result.GetRootHash()
	main, err := reader.proofTrie.Recreate(holders.NewDefaultRootHashesHolder(root))
	if err != nil {
		return vm.DRWALocalRecordFault("registration ACK held application root", ErrRegistrationAckUnavailable, err)
	}
	if check.IfNil(main) {
		return ErrRegistrationAckUnavailable
	}
	accountProof, accountBytes, err := main.GetProof(core.SystemAccountAddress)
	if err != nil {
		return vm.DRWALocalRecordFault("registration ACK held application account", ErrRegistrationAckUnavailable, err)
	}
	if len(accountProof) == 0 || len(accountBytes) == 0 {
		return ErrRegistrationAckUnavailable
	}
	account, err := reader.accountFactory.CreateAccount(core.SystemAccountAddress)
	if err != nil {
		return err
	}
	user, ok := account.(state.UserAccountHandler)
	if !ok {
		return ErrRegistrationAckUnavailable
	}
	if err = reader.args.Marshaller.Unmarshal(user, accountBytes); err != nil {
		return keepNodeLocalFault(err, ErrRegistrationAckUnavailable)
	}
	if !bytes.Equal(user.AddressBytes(), core.SystemAccountAddress) || len(user.GetRootHash()) == 0 {
		return ErrRegistrationAckUnavailable
	}
	dat, err := main.Recreate(holders.NewDefaultRootHashesHolder(user.GetRootHash()))
	if err != nil {
		return vm.DRWALocalRecordFault("registration ACK held application data", ErrRegistrationAckUnavailable, err)
	}
	if check.IfNil(dat) {
		return ErrRegistrationAckUnavailable
	}
	dataProof, err := state.RegistrationDataTrieProof(dat, reader.args.Hasher, key)
	if err != nil {
		return keepNodeLocalFault(err, ErrRegistrationAckUnavailable)
	}
	value, err := reader.readFrom(func(AccountItemWitness) ([]byte, interface{}, error) { return root, nil, nil },
		core.SystemAccountAddress, key, AccountItemWitness{AccountProof: accountProof, DataProof: dataProof}, limit)
	if err != nil {
		return err
	}
	e, err := carrier.decode(value)
	if err != nil || !isRegistrationAppliedEnvelope(e, ref.Shard) || !bytes.Equal(e.tokenID, ref.Token) ||
		!bytes.Equal(e.effectID, ref.Effect) || !bytes.Equal(e.legID, ref.Consumer) {
		return ErrRegistrationAckUnavailable
	}
	outcome, err := registrationAppliedHistoryCommitment(c.destination.codec, e.effectID, e.openCommitment, ref.Leg, ref.Shard, result.GetHeaderHash(), key, value)
	if err != nil || !bytes.Equal(outcome, ref.Outcome) {
		return ErrRegistrationAckUnavailable
	}
	return nil
}

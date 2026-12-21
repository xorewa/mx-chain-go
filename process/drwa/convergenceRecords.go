package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// EXPERIMENTAL physical representation of the existing ConvergenceState.
// GAS-backed phase contexts reuse the owning action and immutable digest.
// No allocated release prefix/codec, additional nonce or production importer.
const convergencePrefix = core.ProtectedKeyPrefix + "DRWA@convergence@"

var errConvergence = errors.New("invalid DRWA convergence construction")

type convergenceTransition struct {
	action, digest, token, target, dependencies, requiredSet []byte
	version                                                  uint64
	shards                                                   []uint32
	context                                                  *convergencePhaseContext
}

// convergencePhaseContext is DRWA's experimental containing context, not a
// wire field or a new identity. The native owner resolves every byte against
// its canonical family/phase, original source/outcome and lawful successor
// lineage. predecessor is the exact durable prerequisite receipt commitment.
// No family or phase value is allocated here. A nil context retains ONLY the
// existing CEB_CURRENTIZATION/CURRENT_ACK representation; an explicit context
// cannot name that pair. Every other pair requires an explicit context, which
// never defaults a missing coordinate to that family or phase.
type convergencePhaseContext struct {
	family, phase, lineage, predecessor []byte
}

// convergenceHost belongs to the exclusive native metachain GAS/phase owner.
// No default exists. VerifyTransition binds the FULL immutable authoritative
// GAS/action/phase/CEB/dependency body and exact configured required shard set.
// VerifyAck proves payload membership in the complete producing result and the
// authenticated S/result/root/H/M/B relation under the qualified route predicate;
// its returned producer is independent of the payload's claimed shard. It also
// proves exact local application and every required dependency, not presence.
// Admission positively authenticates canonical phase creation and non-reuse,
// co-journals its durable creation receipt, and reserves retained capacity AND
// prepaid full fan-out/ACK/parent work. Missing progress is not that evidence;
// after compaction/loss the retained owner receipt must prevent recreation.
// The immutable lineage binds original source/outcome and any lawful successor;
// parent checks include metachain's OWN required evidence, separately from the
// execution-shard bitmap. These obligations have no permissive default host.
// Complete and VerifyParent operate on that SAME parent's durable phase receipt
// within the same T04 stores. Actual G3/funding/ACK producers remain unwired gates.
type convergenceHost interface {
	VerifyTransition(binding []byte) error
	Admission(binding []byte, retainedBytes uint64) error
	VerifyAck(binding, ack, evidence []byte) (uint32, error)
	Complete(binding, commitment []byte) (*vmcommon.VMOutput, error)
	VerifyParent(binding, commitment []byte) error
	IsInterfaceNil() bool
}

// convergenceAckAttachment is the optional service of a host whose family's
// acknowledgement has a further part the host authenticated in VerifyAck (the
// bootstrap family: the shard's commitment to its local state). The part
// returned after a successful VerifyAck becomes part of the shard's entry, so
// that the phase's completed commitment binds it. A host without the service,
// or with nothing to attach, leaves the entry as it always was.
type convergenceAckAttachment interface {
	ackAttachment() []byte
}

type convergenceRecords struct {
	codec     *registrationRecords
	boundary  *RollbackContainment
	host      convergenceHost
	maxShards int
}

type convergenceProgress struct {
	status     string
	bitmap     []byte
	acks       [][]byte
	commitment []byte
}

func newConvergenceRecords(accounts state.AccountsAdapter, boundary *RollbackContainment,
	marshaller marshal.Marshalizer, hasher hashing.Hasher, maxBytes, maxShards int,
	host convergenceHost) (*convergenceRecords, error) {
	if boundary == nil || check.IfNil(host) || maxShards <= 0 || maxShards > maxBytes/6 {
		return nil, errConvergence
	}
	owned := false
	for _, store := range boundary.stores {
		if store == accounts {
			owned = true
		}
	}
	if !owned {
		return nil, errConvergence
	}
	codec, err := newRegistrationRecords(accounts, marshaller, hasher, maxBytes)
	if err != nil {
		return nil, err
	}
	return &convergenceRecords{codec: codec, boundary: boundary, host: host, maxShards: maxShards}, nil
}

func (r *convergenceRecords) encode(t convergenceTransition) (key, binding []byte, err error) {
	if len(t.token) > r.codec.maxBytes || !vmcommon.ValidateToken(t.token) ||
		len(t.action) != r.codec.hasher.Size() || len(t.digest) != r.codec.hasher.Size() ||
		len(t.target) != r.codec.hasher.Size() || len(t.dependencies) != r.codec.hasher.Size() ||
		len(t.requiredSet) != r.codec.hasher.Size() || len(t.shards) == 0 || len(t.shards) > r.maxShards {
		return nil, nil, errConvergence
	}
	ids := make([][]byte, len(t.shards))
	for i, shard := range t.shards {
		if shard == core.MetachainShardId || i > 0 && shard <= t.shards[i-1] {
			return nil, nil, errConvergence
		}
		ids[i] = binary.BigEndian.AppendUint32(nil, shard)
	}
	set, err := r.codec.frame(ids...)
	if err != nil || !bytes.Equal(r.codec.hasher.Compute(string(set)), t.requiredSet) {
		return nil, nil, errConvergence
	}
	family, phase := []byte("CEB_CURRENTIZATION"), []byte("CURRENT_ACK")
	var extra [][]byte
	if t.context != nil {
		c := t.context
		if len(c.family) == 0 || len(c.phase) == 0 || len(c.lineage) == 0 || len(c.predecessor) != r.codec.hasher.Size() {
			return nil, nil, errConvergence
		}
		if bytes.Equal(c.family, family) && bytes.Equal(c.phase, phase) {
			return nil, nil, errConvergence
		}
		family, phase = c.family, c.phase
		extra = [][]byte{c.lineage, c.predecessor}
	}
	fields := [][]byte{family, t.action, t.digest, phase, t.token,
		binary.BigEndian.AppendUint64(nil, t.version), t.target, t.dependencies, t.requiredSet, set}
	binding, err = r.codec.frame(append(fields, extra...)...)
	if err != nil {
		return nil, nil, err
	}
	identityFields := [][]byte{family, t.action, phase}
	if t.context != nil {
		identityFields = append(identityFields, t.context.lineage)
	}
	identity, err := r.codec.frame(identityFields...)
	return append([]byte(convergencePrefix), identity...), binding, err
}

func (r *convergenceRecords) value(binding []byte, p *convergenceProgress) ([]byte, error) {
	acks, err := r.codec.frame(p.acks...)
	if err != nil {
		return nil, err
	}
	preimage, err := r.codec.frame(binding, p.bitmap, acks)
	if err != nil {
		return nil, err
	}
	p.commitment = r.codec.hasher.Compute(string(preimage))
	return r.codec.frame(binding, []byte(p.status), p.bitmap, acks, p.commitment)
}

func (r *convergenceRecords) read(key []byte) ([]byte, error) {
	account, err := r.codec.state.systemAccount()
	if err != nil {
		return nil, err
	}
	value, _, err := account.RetrieveValue(bytes.Clone(key))
	if err != nil {
		return nil, err
	}
	if len(value) > r.codec.maxBytes {
		return nil, errConvergence
	}
	return bytes.Clone(value), nil
}

func (r *convergenceRecords) load(key, binding []byte, count int) (*convergenceProgress, error) {
	value, err := r.read(key)
	if err != nil {
		return nil, err
	}
	return r.decodeProgress(value, binding, count)
}

// decodeProgress is the existing byte-only convergence value check, also
// reused by the network-only codec without opening a store or runtime family.
func (r *convergenceRecords) decodeProgress(value, binding []byte, count int) (*convergenceProgress, error) {
	f, err := r.codec.unframe(value, 5)
	if err != nil || !bytes.Equal(f[0], binding) || len(f[2]) != common.GetBitmapSize(count) {
		return nil, errConvergence
	}
	acks, err := r.codec.unframe(f[3], count)
	if err != nil {
		return nil, errConvergence
	}
	if count%8 != 0 && f[2][len(f[2])-1]&byte(0xff<<uint(count%8)) != 0 {
		return nil, errConvergence
	}
	p := &convergenceProgress{status: string(f[1]), bitmap: f[2], acks: acks}
	for i, ack := range acks {
		set := p.bitmap[i/8]&(1<<uint(i%8)) != 0
		if set && len(ack) != r.codec.hasher.Size() || !set && len(ack) != 0 {
			return nil, errConvergence
		}
	}
	if p.status != "PENDING" && p.status != "COMPLETE" || p.status == "COMPLETE" && !p.full() {
		return nil, errConvergence
	}
	canonical, err := r.value(binding, p)
	if err != nil || !bytes.Equal(canonical, value) {
		return nil, errConvergence
	}
	return p, nil
}

func (p *convergenceProgress) full() bool {
	for i := range p.acks {
		if p.bitmap[i/8]&(1<<uint(i%8)) == 0 {
			return false
		}
	}
	return true
}

func (r *convergenceRecords) save(key, binding []byte, p *convergenceProgress) error {
	value, err := r.value(binding, p)
	if err != nil {
		return err
	}
	// Reload after host parent effects: no stale account can overwrite its writes.
	account, err := r.codec.state.systemAccount()
	if err != nil {
		return err
	}
	if err = account.SaveKeyValue(key, value); err != nil {
		return err
	}
	return r.codec.state.accounts.SaveAccount(account)
}

func (r *convergenceRecords) verifyParent(key, binding []byte, count int, p *convergenceProgress) error {
	if err := r.verifyState(key, func() error {
		return r.host.VerifyParent(bytes.Clone(binding), bytes.Clone(p.commitment))
	}); err != nil {
		return err
	}
	current, err := r.load(key, binding, count)
	if err != nil || current.status != p.status || !bytes.Equal(current.commitment, p.commitment) {
		return keepNodeLocalFault(err, errConvergence)
	}
	return nil
}

// Authentication is read-only across EVERY participating native store, not
// only this progress key. Reuse registration's original root/journal check to
// detect unrelated writes and same-value journal entries as well. Admission
// and Complete retain their distinct allowed-write contracts inside Execute.
func (r *convergenceRecords) verifyState(key []byte, verify func() error) error {
	before, err := r.read(key)
	if err != nil {
		return err
	}
	if err = verifyRegistrationState(r.boundary.stores, verify); err != nil {
		if errors.Is(err, errInvalidRegistrationRecord) {
			// Retain this owner's existing convergence-refusal identity as
			// well as the reused native root/journal check's exact cause.
			return errors.Join(errConvergence, err)
		}
		return err
	}
	after, err := r.read(key)
	if err != nil {
		return err
	}
	if !bytes.Equal(before, after) {
		return errConvergence
	}
	return nil
}

func (r *convergenceRecords) create(t convergenceTransition) error {
	operation, err := r.prepareCreate(t)
	if err != nil {
		return err
	}
	return r.boundary.Execute(operation)
}

// creationWrites is everything the creation of t's phase will retain, as a
// list for one read-only charge with the operation's other writes
// (ConvergenceHost.admitsRetained): the host's admission writes, where the
// host has that service (the node's canonical host has). It refuses what the
// creation refuses before its first write - the transition's encoding, the
// host's authentication of the binding, a record of the phase that exists
// and is not the one a repeat leaves alone. A phase that exists and is
// consistent retains nothing more: no writes, no error. It writes nothing.
func (r *convergenceRecords) creationWrites(t convergenceTransition) ([]scopedAdmissionWrite, error) {
	key, binding, retained, err := r.reservedByCreate(t)
	if err != nil {
		return nil, err
	}
	count := len(t.shards)
	if err = r.host.VerifyTransition(bytes.Clone(binding)); err != nil {
		return nil, err
	}
	old, err := r.read(key)
	if err != nil {
		return nil, err
	}
	if len(old) != 0 {
		p, e := r.load(key, binding, count)
		if e == nil && p.status == "COMPLETE" {
			e = r.verifyParent(key, binding, count, p)
		}
		return nil, e
	}
	if admitting, asks := r.host.(interface {
		admissionWrites(binding []byte, retainedBytes uint64) ([]scopedAdmissionWrite, error)
	}); asks {
		return admitting.admissionWrites(bytes.Clone(binding), retained)
	}
	return nil, nil
}

// admitsCreate is the read-only form of create: whether the creation of t's
// phase, made after the writes in prior in the same journal, would be
// refused - by anything creationWrites refuses, or by the chain-global
// budget for the whole list. It writes nothing. A host without the service
// is asked nothing about the budget.
func (r *convergenceRecords) admitsCreate(t convergenceTransition, prior ...scopedAdmissionWrite) error {
	own, err := r.creationWrites(t)
	if err != nil || len(own) == 0 {
		return err
	}
	if charging, asks := r.host.(interface {
		admitsRetained(writes ...scopedAdmissionWrite) error
	}); asks {
		return charging.admitsRetained(append(append([]scopedAdmissionWrite(nil), prior...), own...)...)
	}
	return nil
}

// reservedByCreate is the one computation of what the creation of t's phase
// binds and reserves: the phase record's key, the transition's binding, and
// the number of bytes the creation reserves on the host - the key and the
// record's value at its largest (COMPLETE, every shard acknowledged). It
// authenticates nothing, reads no state and writes nothing; it refuses only
// what the transition's encoding refuses. prepareCreate, creationWrites and a
// read-only check made before the transition can be authenticated (a
// registration, whose token does not exist yet) all take the figures here.
func (r *convergenceRecords) reservedByCreate(t convergenceTransition) (key, binding []byte, retained uint64, err error) {
	key, binding, err = r.encode(t)
	if err != nil {
		return nil, nil, 0, err
	}
	count := len(t.shards)
	bound := &convergenceProgress{status: "COMPLETE", bitmap: make([]byte, common.GetBitmapSize(count)), acks: make([][]byte, count)}
	for i := range bound.acks {
		bound.bitmap[i/8] |= 1 << uint(i%8)
		bound.acks[i] = make([]byte, r.codec.hasher.Size())
	}
	value, err := r.value(binding, bound)
	if err != nil {
		return nil, nil, 0, err
	}
	return key, binding, uint64(len(key)) + uint64(len(value)), nil
}

// prepareCreate separates bounded immutable preparation from journal entry.
// The returned private body must run inside this records owner's ORIGINAL
// containment operation, including when composed after registration writes.
// It does not enter Execute, retain an output, authenticate native ingress or
// acquire another owner. The standalone create path above keeps its existing
// boundary; native registration composition still owes its actual providers.
func (r *convergenceRecords) prepareCreate(t convergenceTransition) (func() (*vmcommon.VMOutput, error), error) {
	// Ensure the full retained state fits BEFORE host/admission work or creation.
	key, binding, retained, err := r.reservedByCreate(t)
	if err != nil {
		return nil, err
	}
	count := len(t.shards)
	return func() (*vmcommon.VMOutput, error) {
		if e := r.verifyState(key, func() error { return r.host.VerifyTransition(bytes.Clone(binding)) }); e != nil {
			return nil, e
		}
		old, e := r.read(key)
		if e != nil {
			return nil, e
		}
		if len(old) != 0 {
			p, e := r.load(key, binding, count)
			if e == nil && p.status == "COMPLETE" {
				e = r.verifyParent(key, binding, count, p)
			}
			return nil, e
		}
		if e = r.host.Admission(bytes.Clone(binding), retained); e != nil {
			return nil, e
		}
		current, e := r.read(key)
		if e != nil {
			return nil, e
		}
		if len(current) != 0 {
			return nil, errConvergence
		}
		return nil, r.save(key, binding, &convergenceProgress{status: "PENDING",
			bitmap: make([]byte, common.GetBitmapSize(count)), acks: make([][]byte, count)})
	}, nil
}

func (r *convergenceRecords) acknowledge(t convergenceTransition, shard uint32, localExecution, evidence []byte) error {
	acknowledge, err := r.prepareAcknowledgement(t, shard, localExecution, evidence)
	if err != nil {
		return err
	}
	return r.boundary.Execute(acknowledge)
}

// acknowledgeOwned credits the existing durable K in the original receiving
// operation. The native caller still supplies the canonical producer evidence;
// receipt authentication and the retained parent checks remain mandatory.
func (r *convergenceRecords) acknowledgeOwned(operation *rollbackOperation, t convergenceTransition, shard uint32, localExecution, evidence []byte) error {
	if r == nil || r.codec == nil || r.codec.state == nil {
		return errConvergence
	}
	return operation.withWrite(r.boundary, r.codec.state.accounts, func() error {
		acknowledge, err := r.prepareAcknowledgement(t, shard, localExecution, evidence)
		if err != nil {
			return err
		}
		_, err = acknowledge()
		return err
	})
}

func (r *convergenceRecords) prepareAcknowledgement(t convergenceTransition, shard uint32,
	localExecution, evidence []byte) (func() (*vmcommon.VMOutput, error), error) {
	key, binding, err := r.encode(t)
	if err != nil {
		return nil, err
	}
	if len(localExecution) != r.codec.hasher.Size() || len(evidence) == 0 || len(evidence) > r.codec.maxBytes {
		return nil, errConvergence
	}
	index := -1
	for i, required := range t.shards {
		if required == shard {
			index = i
		}
	}
	if index < 0 {
		return nil, errConvergence
	}
	count := len(t.shards)
	ack, err := r.codec.frame(binding, binary.BigEndian.AppendUint32(nil, shard), localExecution)
	if err != nil {
		return nil, err
	}
	evidence = bytes.Clone(evidence)
	return func() (*vmcommon.VMOutput, error) {
		if e := r.verifyState(key, func() error { return r.host.VerifyTransition(bytes.Clone(binding)) }); e != nil {
			return nil, e
		}
		// The origin must already have retained this exact convergence phase.
		// VerifyAck cannot create a phase or use a different phase's admission.
		p, e := r.load(key, binding, count)
		if e != nil {
			return nil, e
		}
		var producer uint32
		e = r.verifyState(key, func() error {
			var err error
			producer, err = r.host.VerifyAck(bytes.Clone(binding), bytes.Clone(ack), bytes.Clone(evidence))
			return err
		})
		if e != nil {
			return nil, e
		}
		if producer != shard {
			return nil, errConvergence
		}
		// The shard's entry in the phase record: the hash of its
		// acknowledgement, and, for a family whose acknowledgement has a
		// further authenticated part, the hash of that entry with the part.
		// The phase's completed commitment is over these entries.
		entry := r.codec.hasher.Compute(string(ack))
		if attached, attaches := r.host.(convergenceAckAttachment); attaches {
			if part := attached.ackAttachment(); len(part) != 0 {
				joined, e := r.codec.frame(entry, part)
				if e != nil {
					return nil, errConvergence
				}
				entry = r.codec.hasher.Compute(string(joined))
			}
		}
		credited := p.bitmap[index/8]&(1<<uint(index%8)) != 0
		if credited && !bytes.Equal(p.acks[index], entry) {
			return nil, errConvergence
		}
		if p.status == "COMPLETE" {
			return nil, r.verifyParent(key, binding, count, p)
		}
		if credited {
			return nil, nil // authenticate before recognizing the existing credit
		}
		p.bitmap[index/8] |= 1 << uint(index%8)
		p.acks[index] = entry
		return nil, r.save(key, binding, p)
	}, nil
}

// observe reauthenticates the same canonical owner/context used by state and
// ACK matching. No API/indexer label or current target hash substitutes for a
// retained phase. Completed observations also require the durable parent.
// Returned progress is detached; it is not lifecycle or finality permission.
func (r *convergenceRecords) observe(t convergenceTransition) (binding []byte, progress *convergenceProgress, err error) {
	key, encoded, err := r.encode(t)
	if err != nil {
		return nil, nil, err
	}
	count := len(t.shards)
	err = r.boundary.execute(func() ([]*vmcommon.VMOutput, error) {
		if e := r.verifyState(key, func() error { return r.host.VerifyTransition(bytes.Clone(encoded)) }); e != nil {
			return nil, e
		}
		p, e := r.load(key, encoded, count)
		if e != nil {
			return nil, e
		}
		if p.status == "COMPLETE" {
			if e = r.verifyParent(key, encoded, count, p); e != nil {
				return nil, e
			}
		}
		binding, progress = bytes.Clone(encoded), p
		return nil, nil
	})
	if err != nil {
		return nil, nil, err
	}
	return binding, progress, nil
}

func (r *convergenceRecords) complete(t convergenceTransition) error {
	complete, err := r.prepareComplete(t)
	if err != nil {
		return err
	}
	return r.boundary.Execute(complete)
}

// completeOwned uses the same durable ACK and parent checks under the native
// activation operation. Its pending output belongs to that original caller.
func (r *convergenceRecords) completeOwned(operation *rollbackOperation, t convergenceTransition) (*vmcommon.VMOutput, error) {
	if r == nil || r.codec == nil || r.codec.state == nil {
		return nil, errConvergence
	}
	var output *vmcommon.VMOutput
	err := operation.withWrite(r.boundary, r.codec.state.accounts, func() error {
		complete, err := r.prepareComplete(t)
		if err != nil {
			return err
		}
		output, err = complete()
		return err
	})
	if err != nil {
		return nil, err
	}
	return output, nil
}

func (r *convergenceRecords) prepareComplete(t convergenceTransition) (func() (*vmcommon.VMOutput, error), error) {
	key, binding, err := r.encode(t)
	if err != nil {
		return nil, err
	}
	count := len(t.shards)
	return func() (*vmcommon.VMOutput, error) {
		if e := r.verifyState(key, func() error { return r.host.VerifyTransition(bytes.Clone(binding)) }); e != nil {
			return nil, e
		}
		p, e := r.load(key, binding, count)
		if e != nil {
			return nil, e
		}
		if p.status == "COMPLETE" {
			return nil, r.verifyParent(key, binding, count, p)
		}
		if !p.full() {
			return nil, errConvergence
		}
		output, e := r.host.Complete(bytes.Clone(binding), bytes.Clone(p.commitment))
		if e != nil {
			return nil, e
		}
		if output == nil || output.ReturnCode != vmcommon.Ok {
			return nil, errConvergence
		}
		if e = r.verifyParent(key, binding, count, p); e != nil {
			return nil, e
		}
		p.status = "COMPLETE"
		return output, r.save(key, binding, p)
	}, nil
}

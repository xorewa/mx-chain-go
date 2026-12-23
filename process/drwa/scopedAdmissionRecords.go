package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/hashing"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

// DRWA-defined EXPERIMENTAL storage/preimage domains, not Part B L346 release
// allocations. All records use the existing native protected system-account
// trie and existing bounded Batch framing. No ordinary dispatcher imports this.
const scopedAdmissionPrefix = core.ProtectedKeyPrefix + "DRWA@scopedAdmission@"

var errScopedAdmission = errors.New("invalid DRWA scoped admission construction")

// scopedAdmissionMandates is owned by protected ingress, not by the requester.
// Verify must authenticate the EXACT scope, purpose, predecessor and digest.
// ENROLL additionally requires the actual native creating sender, lawful initial
// business appointment and successor possession; SUCCESSOR requires lawful
// scoped succession/recovery AND separate successor possession. ADMISSION and
// WITHDRAW require their distinct current lawful purposes and every prescribed
// independent approval. Routine signing alone grants no withdrawal mandate.
//
// There is deliberately no default implementation or caller boolean. The real
// native producer/constitution adapter remains a first-consumer prerequisite.
// Synthetic test implementations establish no real appointment or admission.
type scopedAdmissionMandates interface {
	Verify(purpose string, scope, predecessor, digest, evidence []byte) error
	IsInterfaceNil() bool
}

type scopedAdmissionLimits struct {
	recordBytes                                int
	records, retainedBytes, newRecordsPerEpoch uint64
}

// scopedAdmissionRecords is an unwired F04/M47 construction (A L1260-1312,
// E.8). Its operation owner supplies native evaluated-header context, canonical
// state and exclusive stores. T04 owns every mutation, save and output. The
// admission reader reloads native state instead of retaining an allow cache.
// Native Commit alone is NOT canonical effectivity or a finality proof.
type scopedAdmissionRecords struct {
	codec      *registrationRecords
	boundary   *RollbackContainment
	mandates   scopedAdmissionMandates
	domain     []byte
	limits     scopedAdmissionLimits
	timeSource HeaderTimeSource
	// OQ4 has no owner approval. Production constructors leave this false.
	EnableOQ4DestinationExemptBudget bool
}

func newScopedAdmissionRecords(accounts state.AccountsAdapter, boundary *RollbackContainment,
	marshaller marshal.Marshalizer, hasher hashing.Hasher, domain []byte,
	limits scopedAdmissionLimits, mandates scopedAdmissionMandates, timeSource HeaderTimeSource) (*scopedAdmissionRecords, error) {
	if boundary == nil || check.IfNil(mandates) || check.IfNil(timeSource) || timeSource.GetAccountsAdapter() != accounts || len(domain) == 0 ||
		limits.records == 0 || limits.retainedBytes == 0 || limits.newRecordsPerEpoch == 0 {
		return nil, errScopedAdmission
	}
	owned := false
	for _, store := range boundary.stores {
		if store == accounts {
			owned = true
		}
	}
	if !owned {
		return nil, errScopedAdmission
	}
	codec, err := newRegistrationRecords(accounts, marshaller, hasher, limits.recordBytes)
	if err != nil {
		return nil, err
	}
	if len(domain) > limits.recordBytes {
		return nil, errScopedAdmission
	}
	return &scopedAdmissionRecords{codec: codec, boundary: boundary, mandates: mandates,
		domain: bytes.Clone(domain), limits: limits, timeSource: timeSource}, nil
}

// scope is exactly L37's native creating-owner/programme/domain tuple. Neither
// an issuer name, a relayer nor recovery changes its immutable owner component.
func (s *scopedAdmissionRecords) scope(owner, program []byte) ([]byte, error) {
	if len(owner) != len(core.SystemAccountAddress) || len(program) == 0 {
		return nil, errScopedAdmission
	}
	return s.codec.frame(s.domain, owner, program)
}

func (s *scopedAdmissionRecords) key(kind string, identity []byte) []byte {
	return append([]byte(scopedAdmissionPrefix+kind+"@"), identity...)
}

func (s *scopedAdmissionRecords) digest(kind string, fields ...[]byte) ([]byte, error) {
	all := append([][]byte{[]byte("DRWA/SCOPED_ADMISSION/" + kind + "/candidate1"), s.domain}, fields...)
	value, err := s.codec.frame(all...)
	if err != nil {
		return nil, err
	}
	return s.codec.hasher.Compute(string(value)), nil
}

func (s *scopedAdmissionRecords) current(account state.UserAccountHandler, scope []byte) ([]byte, error) {
	id, err := s.digest("SCOPE", scope)
	if err != nil {
		return nil, err
	}
	return s.currentAt(account, scope, s.key("current", id))
}

// currentAt is current for the head pointer at key.
func (s *scopedAdmissionRecords) currentAt(account state.UserAccountHandler, scope, key []byte) ([]byte, error) {
	value, _, err := account.RetrieveValue(key)
	if err != nil {
		return nil, err
	}
	f, err := s.codec.unframe(value, 2)
	if err != nil || !bytes.Equal(f[0], scope) || len(f[1]) != s.codec.hasher.Size() {
		return nil, errScopedAdmission
	}
	version, _, err := account.RetrieveValue(s.key("version", f[1]))
	if err != nil {
		return nil, err
	}
	v, err := s.codec.unframe(version, 3)
	if err != nil || !bytes.Equal(v[0], scope) || len(v[2]) == 0 ||
		len(v[1]) != 0 && len(v[1]) != s.codec.hasher.Size() {
		return nil, errScopedAdmission
	}
	expected, err := s.digest("VERSION", v...)
	if err != nil || !bytes.Equal(expected, f[1]) {
		return nil, errScopedAdmission
	}
	return bytes.Clone(f[1]), nil
}

func scopedAdmissionTime(context *HeaderTimeContext) (HeaderMilliseconds, uint32, error) {
	if context == nil {
		return 0, 0, errScopedAdmission
	}
	_, shard := context.HeaderIdentity()
	if shard != core.MetachainShardId {
		return 0, 0, errScopedAdmission
	}
	time, epoch, release, err := context.Lease()
	if err != nil {
		return 0, 0, err
	}
	defer release()
	return time, epoch, nil
}

// Retain T05's existing operation capability through native reads/writes. Its
// owner cannot Reset/Begin/End midway through a retained mutation. Acquire only
// AFTER external mandate verification, which may invalidate that capability.
// The bound native owner additionally leases its actual header through the
// whole consumer callback, with a final invalidation check inside T04.
func scopedAdmissionLease(context *HeaderTimeContext) (func(), error) {
	if _, _, err := scopedAdmissionTime(context); err != nil {
		return nil, err
	}
	_, _, release, err := context.Lease()
	return release, err
}

type scopedAdmissionWrite struct{ key, value []byte }

// Capture only this operation's owned predecessors, including its retained
// budget. An unrelated native key is not an authority or duplicate baseline.
func (s *scopedAdmissionRecords) verifyState(keys [][]byte, verify func() error) error {
	read := func(key []byte) ([]byte, error) {
		account, err := s.codec.state.systemAccount()
		if err != nil {
			return nil, err
		}
		value, _, err := account.RetrieveValue(key)
		if err != nil {
			return nil, err
		}
		if len(value) > s.limits.recordBytes {
			return nil, errScopedAdmission
		}
		return bytes.Clone(value), nil
	}
	keys = append(keys, []byte(scopedAdmissionPrefix+"budget"))
	values := make([][]byte, len(keys))
	for i, key := range keys {
		value, err := read(key)
		if err != nil {
			return err
		}
		values[i] = value
	}
	if err := verify(); err != nil {
		return err
	}
	for i, key := range keys {
		value, err := read(key)
		if err != nil {
			return err
		}
		if !bytes.Equal(values[i], value) {
			return errScopedAdmission
		}
	}
	return nil
}

// retain counts EVERY newly retained key/value, including current pointers,
// immutable versions, decisions and withdrawal/replay tombstones. No deletion,
// abandoned-record recycling, per-owner reservation or fee-based capacity claim.
// The fixed budget record must be explicitly provisioned by the eventual native
// genesis/initialization owner. Missing/corrupt counters NEVER mean zero.
// Rate is per evaluated-header epoch, persisted with native state and rollback.
func (s *scopedAdmissionRecords) retain(account state.UserAccountHandler, epoch uint32,
	writes ...scopedAdmissionWrite) error {
	return s.retainRecords(account, epoch, false, writes...)
}

// retainedRead has no mutation surface. Each budget owner still applies its
// own limits and charge rules to the exact bytes returned by the native read.
type retainedRead func([]byte) ([]byte, error)

func accountRetainedRead(account state.UserAccountHandler) retainedRead {
	return func(key []byte) ([]byte, error) {
		value, _, err := account.RetrieveValue(key)
		return value, err
	}
}

// retainedUsage contains only the aggregate arithmetic inputs; it holds no
// record identities or storage references.
type retainedUsage struct {
	count, size, rate uint64
}

// chargeRetainedUsage computes the prospective aggregate usage without changing
// its input. The owning writer continues to validate and persist its own state.
func chargeRetainedUsage(usage retainedUsage, limits scopedAdmissionLimits,
	keyBytes, oldBytes, newBytes uint64, allowGrowth bool) (retainedUsage, error) {
	if usage.count > limits.records || usage.rate > limits.newRecordsPerEpoch || usage.size > limits.retainedBytes {
		return usage, errScopedAdmission
	}
	next := usage
	remaining := limits.retainedBytes - usage.size
	if oldBytes == 0 {
		if usage.count == limits.records || usage.rate == limits.newRecordsPerEpoch ||
			keyBytes > remaining || newBytes > remaining-keyBytes {
			return usage, errScopedAdmission
		}
		next.count++
		next.rate++
		next.size += keyBytes + newBytes
		return next, nil
	}
	if oldBytes != newBytes && (!allowGrowth || newBytes < oldBytes) {
		return usage, errScopedAdmission
	}
	delta := newBytes - oldBytes
	if delta > remaining {
		return usage, errScopedAdmission
	}
	next.size += delta
	return next, nil
}

// The same chain-global budget also accounts for registration's permanent
// intent/association/activation records. Only its explicitly selected writer
// permits positive retained-byte growth on OPEN -> CONSUMED; ordinary scope
// pointers keep their existing fixed-size rule. No decrement or recycling.
func (s *scopedAdmissionRecords) retainRecords(account state.UserAccountHandler, epoch uint32, allowGrowth bool,
	writes ...scopedAdmissionWrite) error {
	usage, rateEpoch, err := s.chargeRecords(account, epoch, allowGrowth, writes...)
	if err != nil {
		return err
	}
	for _, write := range writes {
		if err = account.SaveKeyValue(write.key, bytes.Clone(write.value)); err != nil {
			return err
		}
	}
	budget := make([]byte, 32)
	binary.BigEndian.PutUint64(budget, usage.count)
	binary.BigEndian.PutUint64(budget[8:], usage.size)
	binary.BigEndian.PutUint64(budget[16:], rateEpoch)
	binary.BigEndian.PutUint64(budget[24:], usage.rate)
	if err = account.SaveKeyValue([]byte(scopedAdmissionPrefix+"budget"), budget); err != nil {
		return err
	}
	return s.codec.state.accounts.SaveAccount(account)
}

// tombstone is the permanent record of a decision's withdrawal: ONE function
// forms it, for the admission, which reserves its room, and for the
// withdrawal, which writes it.
func (s *scopedAdmissionRecords) tombstone(id, body []byte) scopedAdmissionWrite {
	return scopedAdmissionWrite{s.key("withdrawn", id), bytes.Clone(body)}
}

// retainAdmissionWith retains the records of a NEW decision's admission and
// reserves, in the same charge and the same write, the room of that
// decision's withdrawal record: one record and its bytes, on the budget's own
// limits, applied after the batch's own charges. The reservation does not
// advance the epoch's rate - the withdrawal record is written once and
// counted once, in the epoch it is written (retainWithdrawal). If anything
// does not fit, nothing is written.
//
// apply false makes every check of it and writes nothing (the read-only form
// of the admission operation, owner decision 77 rule A).
func (s *scopedAdmissionRecords) retainAdmissionWith(account state.UserAccountHandler, epoch uint32, apply bool, reserved scopedAdmissionWrite,
	writes ...scopedAdmissionWrite) error {
	usage, rateEpoch, err := s.chargeRecords(account, epoch, false, writes...)
	if err != nil {
		return err
	}
	room := uint64(len(reserved.key)) + uint64(len(reserved.value))
	effective := usage
	if s.EnableOQ4DestinationExemptBudget {
		exempt, e := s.readDestinationExempt(accountRetainedRead(account), epoch)
		if e != nil {
			return e
		}
		if exempt.count > math.MaxUint64-effective.count || exempt.size > math.MaxUint64-effective.size {
			return errScopedAdmission
		}
		effective.count += exempt.count
		effective.size += exempt.size
	}
	if len(reserved.value) == 0 || effective.count >= s.limits.records || effective.size > s.limits.retainedBytes ||
		room > s.limits.retainedBytes-effective.size {
		return errScopedAdmission
	}
	usage.count++
	usage.size += room
	if !apply {
		return nil
	}
	for _, write := range writes {
		if err = account.SaveKeyValue(write.key, bytes.Clone(write.value)); err != nil {
			return err
		}
	}
	budget := make([]byte, 32)
	binary.BigEndian.PutUint64(budget, usage.count)
	binary.BigEndian.PutUint64(budget[8:], usage.size)
	binary.BigEndian.PutUint64(budget[16:], rateEpoch)
	binary.BigEndian.PutUint64(budget[24:], usage.rate)
	if err = account.SaveKeyValue([]byte(scopedAdmissionPrefix+"budget"), budget); err != nil {
		return err
	}
	return s.codec.state.accounts.SaveAccount(account)
}

// retainWithdrawal writes a withdrawal: its permanent record into the room
// its decision's admission reserved, the issuer's standing when it changes
// (the same size), and the withdrawals' count of this epoch (the same size).
// It charges nothing to the budget record and is refused by none of its
// three limits (owner decision 106). It is NOT exempt from integrity: the
// budget record must be valid and the second record present, well-formed and
// not of a later epoch, or the withdrawal is refused and nothing is written
// (owner decision 115). writes[0] is the permanent record. apply false makes
// every check and writes nothing.
func (s *scopedAdmissionRecords) retainWithdrawal(account state.UserAccountHandler, epoch uint32, apply bool,
	writes ...scopedAdmissionWrite) error {
	if _, err := s.retainedBudget(account, epoch); err != nil {
		return err
	}
	_, count, err := s.exemptWrites(account, epoch)
	if err != nil {
		return err
	}
	if count == math.MaxUint64 || len(writes) == 0 || len(writes[0].value) == 0 {
		return errScopedAdmission
	}
	for i, write := range writes {
		old, _, readErr := account.RetrieveValue(write.key)
		if readErr != nil {
			return readErr
		}
		// The permanent record is new; every other record is a rewrite at
		// its size.
		if (i == 0) != (len(old) == 0) || (i != 0 && len(old) != len(write.value)) {
			return errScopedAdmission
		}
	}
	if !apply {
		return nil
	}
	for _, write := range append(writes, scopedAdmissionWrite{scopedExemptKey(), scopedExemptRecord(epoch, count+1)}) {
		if err = account.SaveKeyValue(write.key, bytes.Clone(write.value)); err != nil {
			return err
		}
	}
	return s.codec.state.accounts.SaveAccount(account)
}

// admitsRecords is the read-only form of retainRecords: every refusal of the
// batch and of the budget, nothing written. An owner's entry uses it to refuse
// a call before the journal's first write (DEFECTS item 24).
func (s *scopedAdmissionRecords) admitsRecords(account state.UserAccountHandler, epoch uint32, allowGrowth bool,
	writes ...scopedAdmissionWrite) error {
	_, _, err := s.chargeRecords(account, epoch, allowGrowth, writes...)
	return err
}

func (s *scopedAdmissionRecords) admitsRecordsRead(read retainedRead, epoch uint32, allowGrowth bool,
	writes ...scopedAdmissionWrite) error {
	_, _, err := s.chargeRecordsRead(read, epoch, allowGrowth, writes...)
	return err
}

// The withdrawals' count (owner decisions 106, 114 item 7 and 115). An
// otherwise valid withdrawal is not refused because the budget is full. "The
// rate field and its guard stay untouched. The withdrawal count lives in a
// second record, and other writers are full when the sum reaches the limit."
// "No unaccounted write or deliberately inaccurate counter is approved."
//
// The second record, beside the budget record: 16 bytes - the epoch and the
// number of withdrawal writes in that epoch. It is written at GENESIS with a
// count of zero, with the budget record and charged as that record is (owner
// decision 117); no code path creates it later; a withdrawal rewrites it at
// the same size.
//   - Every writer of a NEW record is charged on the budget's rate PLUS this
//     count of the epoch of the ask; the record is read only then, so a batch
//     of same-size rewrites reads nothing more and passes at a full epoch as
//     before. A record of an earlier epoch counts as zero.
//   - A record that is ABSENT, not 16 bytes, or of an epoch LATER than the
//     ask's is an integrity failure of the budget's records with the budget
//     record's own disposition: the ask is refused, for every writer that
//     reads it and for a withdrawal. Such a state is not repaired here; its
//     lawful recovery is a separate, owed obligation (owner decision 115).
//
// The stored rate field therefore counts rate-checked writes only and never
// exceeds its limit; retainedBudget and chargeRetainedUsage are unchanged.
const scopedExemptRecordBytes = 16

func scopedExemptKey() []byte { return []byte(scopedAdmissionPrefix + "exempt") }

// exemptWrites reads the second record for an ask at epoch: the stored
// record, and the count that applies to that epoch.
func (s *scopedAdmissionRecords) exemptWrites(account state.UserAccountHandler, epoch uint32) (stored []byte, count uint64, err error) {
	return s.exemptWritesRead(accountRetainedRead(account), epoch)
}

func (s *scopedAdmissionRecords) exemptWritesRead(read retainedRead, epoch uint32) (stored []byte, count uint64, err error) {
	stored, err = read(scopedExemptKey())
	if err != nil {
		return nil, 0, err
	}
	if len(stored) != scopedExemptRecordBytes {
		// Absent or malformed: never "no withdrawals yet".
		return nil, 0, errScopedAdmission
	}
	recorded := binary.BigEndian.Uint64(stored)
	if recorded > uint64(epoch) {
		return nil, 0, errScopedAdmission
	}
	if recorded == uint64(epoch) {
		count = binary.BigEndian.Uint64(stored[8:])
	}
	return stored, count, nil
}

func scopedExemptRecord(epoch uint32, count uint64) []byte {
	record := make([]byte, scopedExemptRecordBytes)
	binary.BigEndian.PutUint64(record, uint64(epoch))
	binary.BigEndian.PutUint64(record[8:], count)
	return record
}

// chargeRecords is the one charging rule of retainRecords and admitsRecords.
// It writes nothing.
func (s *scopedAdmissionRecords) chargeRecords(account state.UserAccountHandler, epoch uint32, allowGrowth bool,
	writes ...scopedAdmissionWrite) (retainedUsage, uint64, error) {
	return s.chargeRecordsRead(accountRetainedRead(account), epoch, allowGrowth, writes...)
}

func (s *scopedAdmissionRecords) chargeRecordsRead(read retainedRead, epoch uint32, allowGrowth bool,
	writes ...scopedAdmissionWrite) (retainedUsage, uint64, error) {
	none := retainedUsage{}
	// A72: only the original fresh-genesis writer may stage this immutable
	// class. Reject the whole ordinary batch before budget/account effects,
	// including same-size replacement, empty deletion and a late bad entry.
	for _, write := range writes {
		if bytes.HasPrefix(write.key, []byte(scopedAdmissionPrefix+"initial@")) {
			return none, 0, errScopedAdmission
		}
	}
	encoded, err := s.retainedBudgetRead(read, epoch)
	if err != nil {
		return none, 0, err
	}
	usage := retainedUsage{count: binary.BigEndian.Uint64(encoded), size: binary.BigEndian.Uint64(encoded[8:]), rate: binary.BigEndian.Uint64(encoded[24:])}
	rateEpoch := binary.BigEndian.Uint64(encoded[16:])
	if uint64(epoch) > rateEpoch {
		rateEpoch, usage.rate = uint64(epoch), 0
	}
	var destinationExempt retainedUsage
	if s.EnableOQ4DestinationExemptBudget {
		destinationExempt, err = s.readDestinationExempt(read, epoch)
		if err != nil {
			return none, 0, err
		}
		if destinationExempt.count > math.MaxUint64-usage.count ||
			destinationExempt.size > math.MaxUint64-usage.size || destinationExempt.rate > math.MaxUint64-usage.rate {
			return none, 0, errScopedAdmission
		}
		usage.count += destinationExempt.count
		usage.size += destinationExempt.size
		usage.rate += destinationExempt.rate
	}
	seen := make(map[string]struct{}, len(writes))
	var exempt uint64
	counted := false
	for _, write := range writes {
		if _, duplicate := seen[string(write.key)]; duplicate {
			return none, 0, errScopedAdmission
		}
		seen[string(write.key)] = struct{}{}
		old, e := read(write.key)
		if e != nil {
			return none, 0, e
		}
		if len(old) == 0 && !counted {
			// The first new record of the batch: from here the epoch's rate
			// is the rate-checked writes plus the withdrawals' count.
			if _, exempt, err = s.exemptWritesRead(read, epoch); err != nil {
				return none, 0, err
			}
			if exempt > math.MaxUint64-usage.rate {
				return none, 0, errScopedAdmission
			}
			usage.rate += exempt
			counted = true
		}
		// Updates are only fixed-size current-version pointers. Their actual
		// retained byte delta is still charged; new immutable keys count once.
		usage, err = chargeRetainedUsage(usage, s.limits, uint64(len(write.key)),
			uint64(len(old)), uint64(len(write.value)), allowGrowth)
		if err != nil {
			return none, 0, err
		}
	}
	// The stored rate is the rate-checked writes alone.
	usage.rate -= exempt
	usage.count -= destinationExempt.count
	usage.size -= destinationExempt.size
	usage.rate -= destinationExempt.rate
	return usage, rateEpoch, nil
}

// reserve charges one new retained record of the given complete size (key and
// largest value) whose owner writes it in the same journal operation. The
// same count, byte and per-epoch limits apply; nothing is ever returned.
func (s *scopedAdmissionRecords) reserve(account state.UserAccountHandler, epoch uint32, retainedBytes uint64) error {
	encoded, err := s.retainedBudget(account, epoch)
	if err != nil {
		return err
	}
	if retainedBytes == 0 {
		return errScopedAdmission
	}
	usage := retainedUsage{count: binary.BigEndian.Uint64(encoded), size: binary.BigEndian.Uint64(encoded[8:]), rate: binary.BigEndian.Uint64(encoded[24:])}
	rateEpoch := binary.BigEndian.Uint64(encoded[16:])
	if uint64(epoch) > rateEpoch {
		rateEpoch, usage.rate = uint64(epoch), 0
	}
	_, exempt, err := s.exemptWrites(account, epoch)
	if err != nil || exempt > math.MaxUint64-usage.rate {
		return keepNodeLocalFault(err, errScopedAdmission)
	}
	usage.rate += exempt
	var destinationExempt retainedUsage
	if s.EnableOQ4DestinationExemptBudget {
		destinationExempt, err = s.readDestinationExempt(accountRetainedRead(account), epoch)
		if err != nil {
			return err
		}
		if destinationExempt.count > math.MaxUint64-usage.count ||
			destinationExempt.size > math.MaxUint64-usage.size || destinationExempt.rate > math.MaxUint64-usage.rate {
			return errScopedAdmission
		}
		usage.count += destinationExempt.count
		usage.size += destinationExempt.size
		usage.rate += destinationExempt.rate
	}
	if usage, err = chargeRetainedUsage(usage, s.limits, 0, 0, retainedBytes, false); err != nil {
		return err
	}
	usage.rate -= exempt
	usage.count -= destinationExempt.count
	usage.size -= destinationExempt.size
	usage.rate -= destinationExempt.rate
	budget := make([]byte, 32)
	binary.BigEndian.PutUint64(budget, usage.count)
	binary.BigEndian.PutUint64(budget[8:], usage.size)
	binary.BigEndian.PutUint64(budget[16:], rateEpoch)
	binary.BigEndian.PutUint64(budget[24:], usage.rate)
	if err = account.SaveKeyValue([]byte(scopedAdmissionPrefix+"budget"), budget); err != nil {
		return err
	}
	return s.codec.state.accounts.SaveAccount(account)
}

// install retains an exact initial/successor body only after its separate
// lawful mandate and successor-possession verifier succeeds. Body publication
// never changes an operational token CEB: this pointer is pre-token scope only.
func (s *scopedAdmissionRecords) install(context *HeaderTimeContext, owner, program, predecessor, body, evidence []byte) error {
	if len(evidence) == 0 || len(evidence) > s.limits.recordBytes {
		return errScopedAdmission
	}
	_, epoch, err := scopedAdmissionTime(context)
	if err != nil {
		return err
	}
	scope, err := s.scope(owner, program)
	if err != nil || len(body) == 0 {
		return errScopedAdmission
	}
	if len(predecessor) != 0 && len(predecessor) != s.codec.hasher.Size() {
		return errScopedAdmission
	}
	predecessor = bytes.Clone(predecessor)
	encoded, err := s.codec.frame(scope, predecessor, body)
	if err != nil {
		return err
	}
	id, err := s.digest("VERSION", scope, predecessor, body)
	if err != nil {
		return err
	}
	scopeID, err := s.digest("SCOPE", scope)
	if err != nil {
		return err
	}
	pointer, err := s.codec.frame(scope, id)
	if err != nil {
		return err
	}
	purpose := "SUCCESSOR"
	if len(predecessor) == 0 {
		purpose = "ENROLL"
	}
	return executeWithHeaderTime(s.boundary, s.timeSource, context, func() (*vmcommon.VMOutput, error) {
		if _, _, e := scopedAdmissionTime(context); e != nil {
			return nil, e
		}
		keys := [][]byte{s.key("version", id), s.key("current", scopeID)}
		if len(predecessor) != 0 {
			keys = append(keys, s.key("version", predecessor))
		}
		if e := s.verifyMandateState(keys, func() error {
			return s.mandates.Verify(purpose, bytes.Clone(scope), bytes.Clone(predecessor), bytes.Clone(id), bytes.Clone(evidence))
		}); e != nil {
			return nil, e
		}
		release, e := scopedAdmissionLease(context)
		if e != nil {
			return nil, e
		}
		defer release()
		// The mandate adapter is an external call. Reacquire the native account
		// before resolving its current pointer, immutable record and budget.
		account, e := s.codec.state.systemAccount()
		if e != nil {
			return nil, e
		}
		old, _, e := account.RetrieveValue(s.key("version", id))
		if e != nil {
			return nil, e
		}
		if len(old) != 0 {
			if !bytes.Equal(old, encoded) {
				return nil, errScopedAdmission
			}
			// Exact retained resubmission never switches back to an old version.
			return nil, nil
		}
		if len(predecessor) == 0 {
			old, _, e = account.RetrieveValue(s.key("current", scopeID))
			if e != nil {
				return nil, e
			}
			if len(old) != 0 {
				return nil, errScopedAdmission
			}
		} else {
			current, e := s.current(account, scope)
			if e != nil || !bytes.Equal(current, predecessor) {
				return nil, keepNodeLocalFault(e, errScopedAdmission)
			}
		}
		e = s.retain(account, epoch, scopedAdmissionWrite{s.key("version", id), encoded}, scopedAdmissionWrite{s.key("current", scopeID), pointer})
		return nil, e
	})
}

// Decision fields follow the explicit admission subject/binding (A L1283-1312).
// validUntil is admission expiry, not a guessed certificate lifetime. The fresh
// REGISTER_TOKEN/ACTIVATE certificates, class lifetime, other independent roles,
// canonical-final intent, fee economics and readiness belong to their consumers.
type scopedAdmissionDecision struct {
	owner, program, issuer, version, commitment, authority []byte
	validUntil                                             HeaderMilliseconds
}

func (s *scopedAdmissionRecords) decisionBody(d scopedAdmissionDecision) ([]byte, []byte, error) {
	scope, err := s.scope(d.owner, d.program)
	if err != nil || len(d.issuer) != len(core.SystemAccountAddress) || len(d.version) == 0 || len(d.commitment) == 0 || len(d.authority) != s.codec.hasher.Size() {
		return nil, nil, errScopedAdmission
	}
	expiry := binary.BigEndian.AppendUint64(nil, uint64(d.validUntil))
	encoded, err := s.codec.frame(scope, d.issuer, d.version, d.commitment, d.authority, expiry)
	return scope, encoded, err
}

// The standing of an issuer in a scope (owner decision 102, answer 4: "A,
// with exact scoped withdrawal and lawful re-admission."; DEFECTS 41). One
// record per (scope, issuer), eight bytes:
//   - created with the value zero by admit, in the same write as the issuer's
//     FIRST decision in that scope;
//   - replaced by one by the withdrawal of any decision of that issuer in
//     that scope, in the same write as that decision's own permanent record;
//   - REQUIRED TO EXIST, with exactly the value zero, by admit for a later
//     decision and by every consumer of "a decision in force". An absent
//     record is not a zero: it is not initialised, and denies (no
//     missing-record-means-zero convention, owner decision 69).
//
// So a withdrawal covers every version of that issuer in that scope, those
// already recorded and those not yet presented, and no decision of that
// issuer is admitted in that scope afterwards: a re-admission contract does
// not exist (owner decision 102: its mechanism is open) - a TEMPORARY
// LIMITATION. The record is a counter so that such a contract can adopt it
// without changing stored state.
//
// INVARIANT: a decision record exists => its issuer's standing record
// exists. admit is the only product writer of a decision record
// (TestQualSP238TheOnlyProductWriterOfADecisionRecordIsAdmit) and creates
// both in one write.
var scopedStandingInForce, scopedStandingWithdrawn = make([]byte, 8), []byte{0, 0, 0, 0, 0, 0, 0, 1}

func (s *scopedAdmissionRecords) standingKey(scope, issuer []byte) ([]byte, error) {
	id, err := s.digest("STANDING", scope, issuer)
	if err != nil {
		return nil, err
	}
	return s.key("standing", id), nil
}

// inForce reads the issuer's standing in the scope: nil only for exactly the
// value zero.
func (s *scopedAdmissionRecords) inForce(account state.UserAccountHandler, key []byte) error {
	standing, _, err := account.RetrieveValue(key)
	if err != nil {
		return err
	}
	if !bytes.Equal(standing, scopedStandingInForce) {
		return errScopedAdmission
	}
	return nil
}

// Identity is separate from immutable payload: conflicting bodies under the
// SAME decision/version must deny rather than obtain another record slot.
func (s *scopedAdmissionRecords) decisionID(scope []byte, d scopedAdmissionDecision) ([]byte, error) {
	return s.digest("DECISION", scope, d.issuer, d.version)
}

func (s *scopedAdmissionRecords) verifyMandateState(keys [][]byte, verify func() error) error {
	// The outer operation rolls back any verifier-side writes to its stores.
	// The owned writes and their checks follow this read-only interval.
	return verifyReadOnlyNativeState(s.boundary.stores, func() error {
		return s.verifyState(keys, verify)
	}, errScopedAdmission)
}

func (s *scopedAdmissionRecords) admit(context *HeaderTimeContext, d scopedAdmissionDecision, evidence []byte) error {
	write, err := s.prepareAdmit(context, d, evidence, s.scopeHead(), true)
	if err != nil {
		return err
	}
	return executeWithHeaderTime(s.boundary, s.timeSource, context, write)
}

// scopedAdmissionHead is where an admission reads the scope's current head:
// its pointer's key and the version it names.
type scopedAdmissionHead struct {
	key                         func(scope []byte) ([]byte, error)
	read                        func(account state.UserAccountHandler, scope []byte) ([]byte, error)
	withdrawalDecisionReference bool
}

// scopeHead is the scope's outer head (current@SCOPE(scope)), the head admit
// has always read.
func (s *scopedAdmissionRecords) scopeHead() scopedAdmissionHead {
	return scopedAdmissionHead{key: func(scope []byte) ([]byte, error) {
		id, err := s.digest("SCOPE", scope)
		if err != nil {
			return nil, err
		}
		return s.key("current", id), nil
	}, read: s.current}
}

// admissionPurposeHead is the scope's REGISTER_TOKEN_ADMISSION purpose head:
// "the programme's current admission set" of the experimental row of owner
// decision 114 item 4, which every consumer of a decision resolves (Claude
// A's ruling, 30 November 2026). The enrolment installs this head.
func (s *scopedAdmissionRecords) admissionPurposeHead() scopedAdmissionHead {
	key := func(scope []byte) ([]byte, error) { return s.authorityPurposeKey(scope, registrationAdmissionPurpose) }
	return scopedAdmissionHead{key: key, withdrawalDecisionReference: true, read: func(account state.UserAccountHandler, scope []byte) ([]byte, error) {
		pointerKey, err := key(scope)
		if err != nil {
			return nil, err
		}
		return s.currentAt(account, scope, pointerKey)
	}}
}

// admitUnderPurposeHead is admit with the scope's admission purpose head as
// the current head, inside the already-running native journal of a lease
// (the admission operation, owner decision 114 item 4; EXPERIMENTAL).
func (s *scopedAdmissionRecords) admitUnderPurposeHeadOwned(operation *rollbackOperation, context *HeaderTimeContext, d scopedAdmissionDecision, evidence []byte) error {
	if s == nil || s.codec == nil || s.codec.state == nil || operation == nil {
		return errScopedAdmission
	}
	return operation.withWrite(s.boundary, s.codec.state.accounts, func() error {
		write, err := s.prepareAdmit(context, d, evidence, s.admissionPurposeHead(), true)
		if err != nil {
			return err
		}
		_, err = withHeaderTime(s.timeSource, context, write)
		return err
	})
}

// checkAdmitUnderPurposeHead is its read-only form: every check of the write,
// the budget's included, and no write (owner decision 77, rule A).
func (s *scopedAdmissionRecords) checkAdmitUnderPurposeHead(context *HeaderTimeContext, d scopedAdmissionDecision, evidence []byte) error {
	if s == nil {
		return errScopedAdmission
	}
	check, err := s.prepareAdmit(context, d, evidence, s.admissionPurposeHead(), false)
	if err != nil {
		return err
	}
	_, err = withHeaderTime(s.timeSource, context, check)
	return err
}

// prepareAdmit validates an admission and returns its one closed write under
// the given head; apply false gives the read-only form.
func (s *scopedAdmissionRecords) prepareAdmit(context *HeaderTimeContext, d scopedAdmissionDecision, evidence []byte, head scopedAdmissionHead,
	apply bool) (func() (*vmcommon.VMOutput, error), error) {
	if len(evidence) == 0 || len(evidence) > s.limits.recordBytes {
		return nil, errScopedAdmission
	}
	time, epoch, err := scopedAdmissionTime(context)
	if err != nil {
		return nil, err
	}
	if time > d.validUntil {
		return nil, errScopedAdmission
	}
	scope, body, err := s.decisionBody(d)
	if err != nil {
		return nil, err
	}
	id, err := s.decisionID(scope, d)
	if err != nil {
		return nil, err
	}
	payload, err := s.digest("ADMISSION", body)
	if err != nil {
		return nil, err
	}
	standingKey, err := s.standingKey(scope, d.issuer)
	if err != nil {
		return nil, err
	}
	return func() (*vmcommon.VMOutput, error) {
		if _, _, e := scopedAdmissionTime(context); e != nil {
			return nil, e
		}
		account, e := s.codec.state.systemAccount()
		if e != nil {
			return nil, e
		}
		current, e := head.read(account, scope)
		if e != nil || !bytes.Equal(current, d.authority) {
			return nil, keepNodeLocalFault(e, errScopedAdmission)
		}
		headKey, e := head.key(scope)
		if e != nil {
			return nil, e
		}
		if e = s.verifyMandateState([][]byte{headKey, s.key("version", current), s.key("decision", id), s.key("withdrawn", id), standingKey}, func() error {
			return s.mandates.Verify("ADMISSION", bytes.Clone(scope), bytes.Clone(current), bytes.Clone(payload), bytes.Clone(evidence))
		}); e != nil {
			return nil, e
		}
		release, e := scopedAdmissionLease(context)
		if e != nil {
			return nil, e
		}
		defer release()
		account, e = s.codec.state.systemAccount()
		if e != nil {
			return nil, e
		}
		current, e = head.read(account, scope)
		if e != nil || !bytes.Equal(current, d.authority) {
			return nil, keepNodeLocalFault(e, errScopedAdmission)
		}
		old, _, e := account.RetrieveValue(s.key("decision", id))
		if e != nil {
			return nil, e
		}
		if len(old) != 0 {
			if !bytes.Equal(old, body) {
				return nil, errScopedAdmission
			}
			// An exact repeat of a decision in force writes nothing. An exact
			// repeat of a decision that was withdrawn is refused: it is no
			// re-admission, and the withdrawal stands (owner decision entry 50,
			// B14, on entry 21 D-4; the M14 carrier calls the same case Denied).
			withdrawn, _, e := account.RetrieveValue(s.key("withdrawn", id))
			if e != nil {
				return nil, e
			}
			if len(withdrawn) != 0 {
				return nil, errScopedAdmission
			}
			// ... and only while the issuer's standing in the scope is in
			// force: the withdrawal of ANOTHER version ended this one too.
			return nil, s.inForce(account, standingKey)
		}
		standing, _, e := account.RetrieveValue(standingKey)
		if e != nil {
			return nil, e
		}
		writes := []scopedAdmissionWrite{{s.key("decision", id), body}}
		switch {
		case len(standing) == 0:
			// The issuer's first decision in this scope.
			writes = append(writes, scopedAdmissionWrite{standingKey, scopedStandingInForce})
		case !bytes.Equal(standing, scopedStandingInForce):
			return nil, errScopedAdmission
		}
		return nil, s.retainAdmissionWith(account, epoch, apply, s.tombstone(id, body), writes...)
	}, nil
}

func (s *scopedAdmissionRecords) withdraw(context *HeaderTimeContext, d scopedAdmissionDecision, evidence []byte) error {
	write, err := s.prepareWithdraw(context, d, evidence, true)
	if err != nil {
		return err
	}
	return executeWithHeaderTime(s.boundary, s.timeSource, context, write)
}

// withdrawOwned runs the same withdrawal inside the already-running original
// native journal of a lease (SP2-38's withdrawal ingress). The journal lease
// supplies no authority: the mandate and every check are the withdrawal's own.
func (s *scopedAdmissionRecords) withdrawOwned(operation *rollbackOperation, context *HeaderTimeContext, d scopedAdmissionDecision, evidence []byte) error {
	return s.withdrawOwnedWith(operation, context, d, evidence, s.scopeHead())
}

func (s *scopedAdmissionRecords) withdrawOwnedWith(operation *rollbackOperation, context *HeaderTimeContext, d scopedAdmissionDecision,
	evidence []byte, head scopedAdmissionHead) error {
	if s == nil || s.codec == nil || s.codec.state == nil || operation == nil {
		return errScopedAdmission
	}
	return operation.withWrite(s.boundary, s.codec.state.accounts, func() error {
		write, err := s.prepareWithdrawWith(context, d, evidence, head, true)
		if err != nil {
			return err
		}
		_, err = withHeaderTime(s.timeSource, context, write)
		return err
	})
}

// prepareWithdraw validates the request and returns the withdrawal's one
// closed write, to be run inside a journal operation at the evaluated header.
//
// apply false gives the read-only form: every check of the write, the budget
// included, and no write.
func (s *scopedAdmissionRecords) prepareWithdraw(context *HeaderTimeContext, d scopedAdmissionDecision, evidence []byte, apply bool) (func() (*vmcommon.VMOutput, error), error) {
	return s.prepareWithdrawWith(context, d, evidence, s.scopeHead(), apply)
}

func (s *scopedAdmissionRecords) prepareWithdrawWith(context *HeaderTimeContext, d scopedAdmissionDecision, evidence []byte,
	head scopedAdmissionHead, apply bool) (func() (*vmcommon.VMOutput, error), error) {
	if head.key == nil || head.read == nil || len(evidence) == 0 || len(evidence) > s.limits.recordBytes {
		return nil, errScopedAdmission
	}
	_, epoch, err := scopedAdmissionTime(context)
	if err != nil {
		return nil, err
	}
	scope, body, err := s.decisionBody(d)
	if err != nil {
		return nil, err
	}
	id, err := s.decisionID(scope, d)
	if err != nil {
		return nil, err
	}
	standingKey, err := s.standingKey(scope, d.issuer)
	if err != nil {
		return nil, err
	}
	return func() (*vmcommon.VMOutput, error) {
		if _, _, e := scopedAdmissionTime(context); e != nil {
			return nil, e
		}
		account, e := s.codec.state.systemAccount()
		if e != nil {
			return nil, e
		}
		stored, _, e := account.RetrieveValue(s.key("decision", id))
		if e != nil {
			return nil, e
		}
		if !bytes.Equal(stored, body) {
			return nil, errScopedAdmission
		}
		current, e := head.read(account, scope)
		if e != nil {
			return nil, e
		}
		// Native M14 signs the immutable reference retained in the admitted
		// decision; a rotation changes who may sign, not that decision's
		// identity. The existing scope-head API signs its current successor
		// coordinate. Both still protect the live head across verification.
		// Architecture:2179-2187 requires current/bound lineage at the use.
		digestReference := current
		if head.withdrawalDecisionReference {
			digestReference = d.authority
		}
		digest, e := s.digest("WITHDRAW", scope, id, body, digestReference)
		if e != nil {
			return nil, e
		}
		currentKey, e := head.key(scope)
		if e != nil {
			return nil, e
		}
		if e = s.verifyMandateState([][]byte{currentKey, s.key("version", current), s.key("decision", id), s.key("withdrawn", id), standingKey}, func() error {
			return s.mandates.Verify("WITHDRAW", bytes.Clone(scope), bytes.Clone(current), bytes.Clone(digest), bytes.Clone(evidence))
		}); e != nil {
			return nil, e
		}
		release, e := scopedAdmissionLease(context)
		if e != nil {
			return nil, e
		}
		defer release()
		account, e = s.codec.state.systemAccount()
		if e != nil {
			return nil, e
		}
		verifiedCurrent, e := head.read(account, scope)
		if e != nil || !bytes.Equal(verifiedCurrent, current) {
			return nil, keepNodeLocalFault(e, errScopedAdmission)
		}
		stored, _, e = account.RetrieveValue(s.key("decision", id))
		if e != nil {
			return nil, e
		}
		if !bytes.Equal(stored, body) {
			return nil, errScopedAdmission
		}
		old, _, e := account.RetrieveValue(s.key("withdrawn", id))
		if e != nil {
			return nil, e
		}
		if len(old) != 0 {
			if !bytes.Equal(old, body) {
				return nil, errScopedAdmission
			}
			return nil, nil
		}
		// Exact permanent tombstone includes immutable decision bytes. There
		// is no TTL, erase or reopening operation. With it the issuer's
		// standing in the scope ends (see standingKey): the first withdrawal
		// of the issuer replaces the record, a later one of another recorded
		// version finds it replaced and writes its own tombstone only. A
		// decision without a standing record was not admitted by admit: the
		// withdrawal is denied and writes nothing.
		standing, _, e := account.RetrieveValue(standingKey)
		if e != nil {
			return nil, e
		}
		writes := []scopedAdmissionWrite{s.tombstone(id, body)}
		switch {
		case bytes.Equal(standing, scopedStandingInForce):
			writes = append(writes, scopedAdmissionWrite{standingKey, scopedStandingWithdrawn})
		case !bytes.Equal(standing, scopedStandingWithdrawn):
			return nil, errScopedAdmission
		}
		return nil, s.retainWithdrawal(account, epoch, apply, writes...)
	}, nil
}

// scopedAdmissionCurrentHead carries the native version-record reference
// authenticated for the admission purpose at this use. The original owner
// must obtain it during the same serialized operation. A scope-wide pointer,
// a requester-supplied reference or a prior successful read supplies no head.
type scopedAdmissionCurrentHead struct {
	context        *HeaderTimeContext
	accounts       state.AccountsAdapter
	scope, version []byte
}

// checkDecision is the read-only admission prerequisite. The operation owner
// must authenticate the head's purpose and lawful current lineage separately,
// then call this reader before any effect within the same T04 execution.
func (s *scopedAdmissionRecords) checkDecision(context *HeaderTimeContext, d scopedAdmissionDecision, head *scopedAdmissionCurrentHead) error {
	_, err := withHeaderTime(s.timeSource, context, func() (*vmcommon.VMOutput, error) {
		return nil, s.checkDecisionAt(context, d, head)
	})
	return err
}

func (s *scopedAdmissionRecords) checkDecisionAt(context *HeaderTimeContext, d scopedAdmissionDecision, head *scopedAdmissionCurrentHead) error {
	time, _, err := scopedAdmissionTime(context)
	if err != nil {
		return err
	}
	release, err := scopedAdmissionLease(context)
	if err != nil {
		return err
	}
	defer release()
	if time > d.validUntil || head == nil || head.context != context || head.accounts != s.codec.state.accounts {
		return errScopedAdmission
	}
	scope, body, err := s.decisionBody(d)
	if err != nil {
		return err
	}
	// A125: only the exact current authority can back this immutable decision.
	// A successor cannot certify the predecessor's decision into currentness.
	if !bytes.Equal(head.scope, scope) || !bytes.Equal(head.version, d.authority) {
		return errScopedAdmission
	}
	id, err := s.decisionID(scope, d)
	if err != nil {
		return err
	}
	account, err := s.codec.state.systemAccount()
	if err != nil {
		return err
	}
	stored, _, err := account.RetrieveValue(s.key("decision", id))
	if err != nil {
		return err
	}
	if !bytes.Equal(stored, body) {
		return errScopedAdmission
	}
	withdrawn, _, err := account.RetrieveValue(s.key("withdrawn", id))
	if err != nil {
		return err
	}
	if len(withdrawn) != 0 {
		return errScopedAdmission
	}
	// In force only while the issuer's standing in the scope is: the
	// withdrawal of any version of that issuer ends every version.
	standingKey, err := s.standingKey(scope, d.issuer)
	if err != nil {
		return err
	}
	return s.inForce(account, standingKey)
}

// installInitialPurposePair is PRIVATE component construction, not a native
// admission provider or dispatcher. owner MUST be the original authenticated
// native creating EOA; original MUST be authenticated original-genesis G6.
// Those concrete producers are not supplied here. enrollmentEvidence holds
// two separately authenticated ENROLL mandates from that same owning context,
// NOT extra public arguments. The selected operation has exactly three args.
// A matching retained G6/body/hash alone establishes none of these facts.
func (s *scopedAdmissionRecords) installInitialPurposePair(context *HeaderTimeContext, owner, original []byte,
	arguments, enrollmentEvidence [][]byte, bodies *authorityBodyCodec, approval *registrationApprovalCodec,
	admissionRole, independentRole []byte) error {
	operation, err := s.prepareInitialPurposePair(context, owner, original, arguments, enrollmentEvidence, bodies, approval, admissionRole, independentRole)
	if err != nil {
		return err
	}
	return executeWithHeaderTime(s.boundary, s.timeSource, context, operation)
}

// installInitialPurposePairOwned borrows the already-running ORIGINAL native
// journal. The private journal lease supplies no issuer or genesis authority;
// those admission prerequisites and every existing proof remain mandatory.
func (s *scopedAdmissionRecords) installInitialPurposePairOwned(operation *rollbackOperation, context *HeaderTimeContext, owner, original []byte,
	arguments, enrollmentEvidence [][]byte, bodies *authorityBodyCodec, approval *registrationApprovalCodec,
	admissionRole, independentRole []byte) error {
	if s == nil || s.codec == nil || s.codec.state == nil {
		return errScopedAdmission
	}
	return operation.withWrite(s.boundary, s.codec.state.accounts, func() error {
		write, err := s.prepareInitialPurposePair(context, owner, original, arguments, enrollmentEvidence, bodies, approval, admissionRole, independentRole)
		if err != nil {
			return err
		}
		_, err = withHeaderTime(s.timeSource, context, write)
		return err
	})
}

func (s *scopedAdmissionRecords) prepareInitialPurposePair(context *HeaderTimeContext, owner, original []byte,
	arguments, enrollmentEvidence [][]byte, bodies *authorityBodyCodec, approval *registrationApprovalCodec,
	admissionRole, independentRole []byte) (func() (*vmcommon.VMOutput, error), error) {
	return s.prepareInitialPurposePairWith(context, owner, original, arguments, enrollmentEvidence, bodies, approval, admissionRole, independentRole, true)
}

// checkInitialPurposePair is the read-only form of installInitialPurposePair:
// every check of the write, the budget's included, and no write. The
// enrolment operation makes it before its lease's first write, so that a
// refused enrolment is an ordinary denial (owner decision 77, rule A); the
// write then repeats every check.
func (s *scopedAdmissionRecords) checkInitialPurposePair(context *HeaderTimeContext, owner, original []byte,
	arguments, enrollmentEvidence [][]byte, bodies *authorityBodyCodec, approval *registrationApprovalCodec,
	admissionRole, independentRole []byte) error {
	if s == nil {
		return errScopedAdmission
	}
	check, err := s.prepareInitialPurposePairWith(context, owner, original, arguments, enrollmentEvidence, bodies, approval, admissionRole, independentRole, false)
	if err != nil {
		return err
	}
	_, err = withHeaderTime(s.timeSource, context, check)
	return err
}

// apply false gives the read-only form: every check of the write, the budget
// included, and no write.
func (s *scopedAdmissionRecords) prepareInitialPurposePairWith(context *HeaderTimeContext, owner, original []byte,
	arguments, enrollmentEvidence [][]byte, bodies *authorityBodyCodec, approval *registrationApprovalCodec,
	admissionRole, independentRole []byte, apply bool) (func() (*vmcommon.VMOutput, error), error) {
	if s == nil || s.codec == nil || bodies == nil || approval == nil || bodies.source != s.codec || approval.source != s.codec ||
		check.IfNil(s.mandates) || len(arguments) != 3 || len(enrollmentEvidence) != 2 || len(original) == 0 || len(original) > s.limits.recordBytes {
		return nil, errScopedAdmission
	}
	for _, list := range [][][]byte{arguments, enrollmentEvidence} {
		for _, v := range list {
			if len(v) == 0 || len(v) > s.limits.recordBytes {
				return nil, errScopedAdmission
			}
		}
	}
	a, err := bodies.decodeInitial(original, admissionRole, independentRole)
	if err != nil {
		return nil, err
	}
	// Repeat the existing native appointment's class admission before
	// the authoritative writer can retain either purpose.
	if _, err := nativeBootstrapClassRole(a.independent.role); err != nil {
		return nil, errScopedAdmission
	}
	if !bytes.Equal(owner, a.owner) || !bytes.Equal(arguments[0], a.programme) {
		return nil, errScopedAdmission
	}
	// Freeze every callback-visible input before invoking a mandate producer.
	original = bytes.Clone(original)
	args := make([][]byte, 3)
	for i, v := range arguments {
		args[i] = bytes.Clone(v)
	}
	evidence := make([][]byte, 2)
	for i, v := range enrollmentEvidence {
		evidence[i] = bytes.Clone(v)
	}
	writes, err := s.initialPurposeWrites(a)
	if err != nil {
		return nil, err
	}
	scope, err := s.scope(a.owner, a.programme)
	if err != nil {
		return nil, err
	}
	identity, err := s.codec.frame(a.owner, a.programme)
	if err != nil {
		return nil, err
	}
	originalKey := s.key("initial", identity)
	keys := [][]byte{originalKey}
	for _, w := range writes {
		keys = append(keys, w.key)
	}
	return func() (*vmcommon.VMOutput, error) {
		at, epoch, err := scopedAdmissionTime(context)
		if err != nil {
			return nil, err
		}
		account, err := s.codec.state.systemAccount()
		if err != nil {
			return nil, err
		}
		retained, _, err := account.RetrieveValue(originalKey)
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(retained, original) {
			return nil, errScopedAdmission
		}
		if err = approval.verifyInitialPossession(args[1], s.domain, a, false, at); err != nil {
			return nil, err
		}
		if err = approval.verifyInitialPossession(args[2], s.domain, a, true, at); err != nil {
			return nil, err
		}
		if err = s.verifyState(keys, func() error {
			for i := 0; i < 2; i++ {
				id := writes[2*i].key[len(scopedAdmissionPrefix+"version@"):]
				// Stop before the next verifier can observe writes made by this one.
				if e := verifyReadOnlyNativeState(s.boundary.stores, func() error {
					return s.mandates.Verify("ENROLL", bytes.Clone(scope), nil, bytes.Clone(id), bytes.Clone(evidence[i]))
				}, errScopedAdmission); e != nil {
					return e
				}
			}
			return nil
		}); err != nil {
			return nil, err
		}
		release, err := scopedAdmissionLease(context)
		if err != nil {
			return nil, err
		}
		defer release()
		account, err = s.codec.state.systemAccount()
		if err != nil {
			return nil, err
		}
		present := 0
		for _, w := range writes {
			old, _, e := account.RetrieveValue(w.key)
			if e != nil {
				return nil, e
			}
			if len(old) != 0 {
				if !bytes.Equal(old, w.value) {
					return nil, errScopedAdmission
				}
				present++
			}
		}
		if present != 0 {
			// Existing records never reach the new-record charging owner.
			// Keep the mandatory retained-budget validation on this path,
			// including exact re-authenticated duplicates.
			if _, err = s.retainedBudget(account, epoch); err != nil {
				return nil, err
			}
			if present == len(writes) {
				return nil, nil
			}
			return nil, errScopedAdmission
		} // partial, corrupt or rotated; never reset
		// Both new-record paths validate the same retained budget through
		// chargeRecordsRead before any write; no separate duplicate read.
		if !apply {
			return nil, s.admitsRecords(account, epoch, false, writes...)
		}
		return nil, s.retainRecords(account, epoch, false, writes...)
	}, nil
}

// retainedBudget validates the existing fixed budget without writing it. An
// exact duplicate must not roll its epoch forward or silently accept corruption.
func (s *scopedAdmissionRecords) retainedBudget(account state.UserAccountHandler, epoch uint32) ([]byte, error) {
	return s.retainedBudgetRead(accountRetainedRead(account), epoch)
}

func (s *scopedAdmissionRecords) retainedBudgetRead(read retainedRead, epoch uint32) ([]byte, error) {
	key := []byte(scopedAdmissionPrefix + "budget")
	encoded, err := read(key)
	if err != nil {
		return nil, err
	}
	if len(encoded) != 32 {
		return nil, errScopedAdmission
	}
	count, size := binary.BigEndian.Uint64(encoded), binary.BigEndian.Uint64(encoded[8:])
	rateEpoch, rate := binary.BigEndian.Uint64(encoded[16:]), binary.BigEndian.Uint64(encoded[24:])
	if count == 0 || size < uint64(len(key)+32) || count > s.limits.records || size > s.limits.retainedBytes || rate > s.limits.newRecordsPerEpoch || uint64(epoch) < rateEpoch {
		return nil, errScopedAdmission
	}
	return encoded, nil
}

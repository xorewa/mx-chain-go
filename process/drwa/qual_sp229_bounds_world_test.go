package drwa

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// SP2-29 (Part A L2220-2228, L11145; ledger L31/L38). EXPERIMENTAL VALUES ONLY:
// every limit in these files is a test input. The owner has adopted no number.
//
// sp229Model is the independent expected model. It is written from the clause,
// not from the production functions: one chain-global budget of retained
// records, retained bytes and new records per epoch, plus the permanent token
// cap; a request is admitted whole or not at all; nothing is ever returned.
//
// Revised by Lane S under owner decision entry 120 from the owner's decisions
// alone (record: evidence/sp2_29_model_s_20261130/MODEL.md, rules R1-R9):
//   - the genesis set holds a second record, the exempt record (entries 117,
//     119): it is planted with the budget and counted in it;
//   - a withdrawal is never refused by the budget (entry 115) and is counted
//     against the per-epoch rate in the exempt record, not in the budget's rate
//     field (entries 106, 114 item 7);
//   - every other writer of a new record is full when rate + exempt count of
//     the same epoch reaches the limit (entry 114 item 7);
//   - no write is uncharged (entry 115): a decision's admission charges, in
//     count and bytes but not in rate, the room of its future withdrawal
//     record (R7, derived from entries 106, 114 item 7 and 115), and creates the
//     record that stands for its issuer in that scope (entry 102 answer 4).
type sp229Limits struct {
	recordBytes                       int
	records, bytes, perEpoch, maxEver uint64
}

type sp229Write struct {
	key   string
	value []byte
}

// sp229StandingLabel begins the model's own label of the standing record
// (MODEL.md, Q1): a record of a construction input, charged by its size; its
// key is not looked up in the store.
const sp229StandingLabel = "ELRONDDRWA@scopedAdmission@standing@"

func (w sp229Write) construction() bool { return strings.HasPrefix(w.key, sp229StandingLabel) }

type sp229Model struct {
	lim                                  sp229Limits
	count, size, rateEpoch, rate, tokens uint64
	// exemptEpoch, exempt: the second record (entries 106, 114 item 7, 117).
	exemptEpoch, exempt uint64
	held                map[string]int
	// reserved: records whose count and bytes were charged when the decision
	// was admitted, written later by its withdrawal (R7).
	reserved map[string]int
	// withdrawn: the records that stand for an issuer in a scope after a
	// withdrawal (entry 102 answer 4): no admission of that issuer in that
	// scope is admitted again.
	withdrawn map[string]bool
}

func sp229NewModel(lim sp229Limits) *sp229Model {
	// R1: the planted genesis set is the budget record and the exempt record.
	return &sp229Model{lim: lim, count: 2, size: uint64(len(sp229BudgetKey) + 32 + len(sp229ExemptKey) + 16), rateEpoch: 10,
		held: map[string]int{}, reserved: map[string]int{}, withdrawn: map[string]bool{}}
}

// exemptAt is the exempt count that weighs on a request asked at epoch.
func (m *sp229Model) exemptAt(epoch uint64) uint64 {
	if epoch == m.exemptEpoch {
		return m.exempt
	}
	return 0
}

func (m *sp229Model) admit(epoch uint64, r sp229Request) bool {
	if r.withdrawal {
		return m.withdraw(epoch, r)
	}
	if epoch < m.rateEpoch || epoch < m.exemptEpoch || r.token && m.tokens >= m.lim.maxEver {
		return false
	}
	for _, w := range r.writes {
		if m.withdrawn[w.key] {
			return false
		}
	}
	rate := m.rate
	if epoch > m.rateEpoch {
		rate = 0
	}
	var fresh, grown uint64
	for _, w := range r.writes {
		old, exists := m.held[w.key]
		switch {
		case !exists:
			fresh++
			grown += uint64(len(w.key) + len(w.value))
		case len(w.value) < old:
			return false
		default:
			grown += uint64(len(w.value) - old)
		}
	}
	// R7: the reserved room is charged in count and bytes, not in rate.
	var reservedCount, reservedBytes uint64
	for _, w := range r.reserve {
		if _, exists := m.held[w.key]; exists {
			continue
		}
		if _, exists := m.reserved[w.key]; exists {
			continue
		}
		reservedCount++
		reservedBytes += uint64(len(w.key) + len(w.value))
	}
	if m.count+fresh+reservedCount > m.lim.records || m.size+grown+reservedBytes > m.lim.bytes {
		return false
	}
	// R6: full when the sum of the rate and the exempt count reaches the limit;
	// a request that retains no new record is not asked about the rate.
	if fresh != 0 && rate+m.exemptAt(epoch)+fresh > m.lim.perEpoch {
		return false
	}
	for _, w := range r.writes {
		m.held[w.key] = len(w.value)
	}
	for _, w := range r.reserve {
		if _, exists := m.held[w.key]; !exists {
			m.reserved[w.key] = len(w.value)
		}
	}
	// The budget record's epoch rolls on every admitted request, as in the
	// original model; only a withdrawal writes no budget record (R5, R7).
	m.count, m.size = m.count+fresh+reservedCount, m.size+grown+reservedBytes
	m.rateEpoch, m.rate = epoch, rate+fresh
	if r.token {
		m.tokens++
	}
	return true
}

// withdraw is never refused by the budget (R3). It writes into reserved room
// (R7), replaces at the same size, and counts one write in the exempt record
// for its epoch (R5). A repeat writes and counts nothing (R9). It is refused
// only for an epoch before the exempt record's own.
func (m *sp229Model) withdraw(epoch uint64, r sp229Request) bool {
	if epoch < m.exemptEpoch {
		return false
	}
	wrote := false
	for _, w := range r.writes {
		old, held := m.held[w.key]
		if _, reserved := m.reserved[w.key]; reserved {
			delete(m.reserved, w.key)
			wrote = true
		} else if !held || old != len(w.value) {
			// Neither reserved nor a same-size replacement: the model admits
			// no other write of a withdrawal.
			return false
		}
		m.held[w.key] = len(w.value)
		if !bytes.Equal(w.value, make([]byte, len(w.value))) && !strings.Contains(w.key, "@withdrawn@") {
			m.withdrawn[w.key] = true
		}
	}
	if wrote {
		if epoch > m.exemptEpoch {
			m.exemptEpoch, m.exempt = epoch, 0
		}
		m.exempt++
	}
	return true
}

func (m *sp229Model) budget() []byte {
	b := binary.BigEndian.AppendUint64(nil, m.count)
	b = binary.BigEndian.AppendUint64(b, m.size)
	b = binary.BigEndian.AppendUint64(b, m.rateEpoch)
	return binary.BigEndian.AppendUint64(b, m.rate)
}

// sp229ExemptGenesis is the exempt record as genesis writes it: 16 bytes with
// a count of zero (entries 117, 119). The decisions do not fix the layout of
// the 16 bytes; sixteen zero bytes are a count of zero (and the genesis epoch,
// zero) under any layout of two unsigned fields, which is the one assumption
// the plant makes (MODEL.md, Q2). The model never reads the layout: it keeps
// its own count of the withdrawals of the epoch and checks the record only by
// equality - unchanged by every request but a writing withdrawal, changed by
// that one.
var sp229ExemptGenesis = make([]byte, 16)

// Synthetic trusted adapters. They authenticate nothing and are labelled so:
// this row bounds resources, the authority rows own the real verifiers.
type sp229Verifier struct{ calls int }

func (v *sp229Verifier) IsInterfaceNil() bool { return v == nil }
func (v *sp229Verifier) VerifyRegistration(string, []byte, []byte, []byte, []byte, []byte, HeaderMilliseconds, uint32) error {
	v.calls++
	return nil
}
func (v *sp229Verifier) VerifyBootstrapCancellation(string, []byte, []byte, HeaderMilliseconds, uint32) error {
	v.calls++
	return nil
}
func (v *sp229Verifier) Verify(string, []byte, []byte, []byte, []byte) error {
	v.calls++
	return nil
}

const sp229BudgetKey = "ELRONDDRWA@scopedAdmission@budget"

// sp229ExemptKey is the exempt record's key (entry 119: 33 bytes).
const sp229ExemptKey = "ELRONDDRWA@scopedAdmission@exempt"

type sp229World struct {
	t            *testing.T
	lim          sp229Limits
	store        *qualNativeStore
	clock        *qualUnboundHeaderTime
	context      *HeaderTimeContext
	epoch        uint32
	time         uint64
	registration *RegistryRegistration
	boundary     *RollbackContainment
	scoped       *scopedAdmissionRecords
	verifier     *sp229Verifier
	model        *sp229Model
}

func sp229New(t *testing.T, lim sp229Limits) *sp229World {
	t.Helper()
	w := &sp229World{t: t, lim: lim, store: qualRegistrationStore(t, 0), clock: qualHeaderTimeOwner(t), epoch: 10, time: 1, verifier: &sp229Verifier{}}
	t.Cleanup(func() { _ = w.store.Close() })
	w.model = sp229NewModel(lim)
	qualRecordPut(t, w.store, []byte(sp229BudgetKey), w.model.budget())
	// R1: the exempt record is planted with the budget, as genesis writes it.
	qualRecordPut(t, w.store, []byte(sp229ExemptKey), sp229ExemptGenesis)
	_, err := w.store.Commit()
	require.NoError(t, err)
	w.build()
	w.header()
	return w
}

func (w *sp229World) build() {
	coordinator := testscommon.NewMultiShardsCoordinatorMock(3)
	coordinator.CurrentShard = core.MetachainShardId
	var err error
	w.registration, w.boundary, err = NewRegistryRegistration(w.store, coordinator, w.lim.maxEver)
	require.NoError(w.t, err)
	w.scoped, err = newScopedAdmissionRecords(w.store, w.boundary, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(),
		[]byte("fixture-domain"), scopedAdmissionLimits{w.lim.recordBytes, w.lim.records, w.lim.bytes, w.lim.perEpoch},
		w.verifier, qualClockSource(w.clock, w.store))
	require.NoError(w.t, err)
}

func (w *sp229World) header() {
	var err error
	w.context, err = w.clock.Begin(&block.MetaBlockV3{Epoch: w.epoch, TimestampMs: w.time})
	require.NoError(w.t, err)
}

// restart commits, reopens the trie at the committed root and rebuilds every
// owner from the same configured inputs. Nothing is carried in memory.
func (w *sp229World) restart() {
	roots, _, err := w.boundary.Commit()
	require.NoError(w.t, err)
	require.NoError(w.t, w.store.RecreateTrie(holders.NewDefaultRootHashesHolder(roots[0])))
	require.Zero(w.t, w.store.JournalLen())
	w.build()
}

func (w *sp229World) resources() RegistrationResourceLimits {
	return RegistrationResourceLimits{w.lim.records, w.lim.bytes, w.lim.perEpoch}
}

type sp229Intent struct {
	body                bootstrapIntentBody
	v                   qualCreationVector
	encoded, digest, id []byte
	token               string
}

func sp229IntentFor(n int) sp229Intent {
	body, _, _, _, v := qualCreationIntent(core.FungibleESDT)
	body.intentNonce = []byte(fmt.Sprintf("nonce-%d", n))
	encoded, digest, id := qualCreationIntentBytes(body)
	return sp229Intent{body, v, encoded, digest, id, fmt.Sprintf("TKN-%06x", n)}
}

func (w *sp229World) admission(i sp229Intent) *RegistrationAdmission {
	owner, err := w.registration.BindIntent(i.id, i.digest, bytes.Repeat([]byte{0x22}, 32), &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), w.lim.recordBytes)
	require.NoError(w.t, err)
	p := []byte("synthetic")
	admit, err := owner.WithRegistrationAdmission(qualClockSource(w.clock, w.store), []byte("n"), 10, w.resources(), w.verifier,
		RegistrationProofs{p, p, p, p, p, p, p, p})
	require.NoError(w.t, err)
	return admit
}

type sp229Scope struct {
	d                           scopedAdmissionDecision
	scope, body, version, value []byte
}

func sp229ScopeFor(n int) sp229Scope {
	s := sp229Scope{body: []byte(fmt.Sprintf("synthetic scoped constitution %d", n))}
	s.d = scopedAdmissionDecision{owner: bytes.Repeat([]byte{byte(n), byte(n >> 8)}, 16), program: []byte("program"), issuer: bytes.Repeat([]byte{2}, 32),
		version: []byte("decision-1"), commitment: []byte("off-chain-evidence-commitment"), validUntil: 200}
	s.scope = qualRecordFrame([]byte("fixture-domain"), s.d.owner, s.d.program)
	s.version = qualScopedHash("VERSION", s.scope, nil, s.body)
	s.d.authority = s.version
	s.value = qualRecordFrame(s.scope, s.d.issuer, s.d.version, s.d.commitment, s.d.authority, binary.BigEndian.AppendUint64(nil, 200))
	return s
}

func (s sp229Scope) decisionID() string {
	return string(qualScopedHash("DECISION", s.scope, s.d.issuer, s.d.version))
}

// A request carries its production call and, independently framed, the exact
// records the clause says it retains.
type sp229Request struct {
	name   string
	token  bool
	writes []sp229Write
	// reserve: records whose room the request charges for a later request
	// (a decision's admission for its withdrawal, R7).
	reserve    []sp229Write
	withdrawal bool
	run        func(*sp229World) error
}

func sp229OpenIntent(i sp229Intent) sp229Request {
	return sp229Request{name: "intent", writes: []sp229Write{{"ELRONDDRWA@registration@intent@" + string(i.id), qualRecordFrame(i.encoded, []byte("OPEN"), nil)}},
		run: func(w *sp229World) error { return w.admission(i).RetainBootstrapIntent(i.encoded, []byte("synthetic")) }}
}

func sp229Register(i sp229Intent) sp229Request {
	token, manager := []byte(i.token), bytes.Repeat([]byte{0x22}, 32)
	return sp229Request{name: "register", token: true, writes: []sp229Write{
		{"ELRONDDRWA@registration@activation@" + i.token, qualRecordFrame(token, i.id, []byte("BootstrapDeny"))},
		{"ELRONDDRWA@registration@token@" + i.token, qualRecordFrame(token, i.id, i.digest, i.encoded, manager)},
		{"ELRONDDRWA@registration@intent@" + string(i.id), qualRecordFrame(i.encoded, []byte("CONSUMED"), token)}},
		run: func(w *sp229World) error {
			// Synthetic native creator: it returns the identifier and writes no
			// native token record. The System-SC tests use the real creator.
			return w.admission(i).RegisterTokenForAuthenticatedCreation(i.id, i.v.body, i.body.issuer, manager,
				i.body.requestedTokenFamily, i.v.profile, i.v.name, i.v.ticker, 6,
				func(state.AccountsAdapter, []byte, []byte, []byte, []byte, []byte, uint32, [][]byte) ([]byte, *vmcommon.VMOutput, error) {
					return bytes.Clone(token), &vmcommon.VMOutput{ReturnCode: vmcommon.Ok, ReturnData: [][]byte{bytes.Clone(token)}}, nil
				})
		}}
}

func sp229Retire(i sp229Intent) sp229Request {
	token, native, proof := []byte(i.token), []byte("native-token-record"), []byte("synthetic")
	return sp229Request{name: "retire", writes: []sp229Write{
		{"ELRONDDRWA@registration@activation@" + i.token, qualRecordFrame(token, i.id, []byte("RetiredDeny"), native, proof, proof, proof)}},
		run: func(w *sp229World) error {
			cancel, err := w.admission(i).owner.WithBootstrapCancellation(qualClockSource(w.clock, w.store), []byte("n"), 10, w.resources(), w.verifier)
			require.NoError(w.t, err)
			return cancel.CancelBootstrapRegistration(token, i.id, proof, proof, proof,
				func(state.AccountsAdapter, []byte, []byte, []byte) ([]byte, error) { return bytes.Clone(native), nil })
		}}
}

func sp229Enroll(s sp229Scope) sp229Request {
	return sp229Request{name: "enroll", writes: []sp229Write{
		{"ELRONDDRWA@scopedAdmission@version@" + string(s.version), qualRecordFrame(s.scope, nil, s.body)},
		{"ELRONDDRWA@scopedAdmission@current@" + string(qualScopedHash("SCOPE", s.scope)), qualRecordFrame(s.scope, s.version)}},
		run: func(w *sp229World) error {
			return w.scoped.install(w.context, s.d.owner, s.d.program, nil, s.body, []byte("synthetic"))
		}}
}

// sp229Standing is the record that stands for the issuer in that scope
// (entry 102 answer 4; entry 114 item 8): created at the issuer's first
// admission in the scope, replaced at the same size by a withdrawal. Its key
// and size are a CONSTRUCTION INPUT from the reviewed design page (Lane E's
// ENROLMENT_INGRESS_MODEL.md, eleventh addition, section 2, as confirmed in
// Lane S's CONFIRMATION_OF_ADDITION_11_409d0bed.md, 21235c46...): a key
// "standing@" + H(scope, issuer) beside the other scoped-admission records
// (27 + 9 + 32 = 68 bytes) and an 8-byte value: s = 76 bytes (MODEL.md, Q1).
// Only its size is charged; its key here is the model's own label.
func sp229Standing(s sp229Scope, withdrawn bool) sp229Write {
	value := make([]byte, 8)
	if withdrawn {
		value[7] = 1
	}
	return sp229Write{sp229StandingLabel + string(qualScopedHash("STANDING-MODEL-LABEL", s.scope, s.d.issuer)), value}
}

func (s sp229Scope) tombstone() sp229Write {
	return sp229Write{"ELRONDDRWA@scopedAdmission@withdrawn@" + s.decisionID(), s.value}
}

func sp229Decide(s sp229Scope) sp229Request {
	return sp229Request{name: "decide", writes: []sp229Write{{"ELRONDDRWA@scopedAdmission@decision@" + s.decisionID(), s.value}, sp229Standing(s, false)},
		reserve: []sp229Write{s.tombstone()},
		run:     func(w *sp229World) error { return w.scoped.admit(w.context, s.d, []byte("synthetic")) }}
}

func sp229Withdraw(s sp229Scope) sp229Request {
	return sp229Request{name: "withdraw", withdrawal: true, writes: []sp229Write{s.tombstone(), sp229Standing(s, true)},
		run: func(w *sp229World) error { return w.scoped.withdraw(w.context, s.d, []byte("synthetic")) }}
}

func (w *sp229World) root() []byte {
	root, err := w.store.RootHash()
	require.NoError(w.t, err)
	return root
}

// apply runs one request through production and through the model and compares
// them. It returns whether the request was admitted.
func (w *sp229World) apply(r sp229Request, label string) bool {
	w.t.Helper()
	before, journal, outputs := w.root(), w.store.JournalLen(), len(w.boundary.outputs)
	budget := bytes.Clone(qualRegistryValue(w.t, w.store, sp229BudgetKey))
	exempt := bytes.Clone(qualRegistryValue(w.t, w.store, sp229ExemptKey))
	registry := bytes.Clone(qualRegistryValue(w.t, w.store, registryCountKey))
	exemptCount, exemptEpoch := w.model.exempt, w.model.exemptEpoch
	expected := w.model.admit(uint64(w.epoch), r)
	err := r.run(w)
	require.Equal(w.t, expected, err == nil, "%s: production %v, model admitted=%v", label, err, expected)
	after := qualRegistryValue(w.t, w.store, sp229BudgetKey)
	require.Equal(w.t, w.model.budget(), after, label)
	// The withdrawals' count of the epoch (entries 106, 114 item 7): the record
	// changes exactly when a withdrawal writes; its layout is not read (Q2).
	exemptAfter := qualRegistryValue(w.t, w.store, sp229ExemptKey)
	require.Len(w.t, exemptAfter, 16, label)
	require.Equal(w.t, w.model.exempt != exemptCount || w.model.exemptEpoch != exemptEpoch, !bytes.Equal(exempt, exemptAfter), label)
	require.Equal(w.t, w.model.tokens, binary.BigEndian.Uint64(qualRegistryValue(w.t, w.store, registryCountKey)), label)
	if !expected {
		// A denied request leaves no retained DRWA state, record or journal entry.
		require.Equal(w.t, before, w.root(), label)
		require.Equal(w.t, journal, w.store.JournalLen(), label)
		require.Len(w.t, w.boundary.outputs, outputs, label)
		require.Equal(w.t, budget, after, label)
		require.Equal(w.t, exempt, qualRegistryValue(w.t, w.store, sp229ExemptKey), label)
		require.Equal(w.t, registry, qualRegistryValue(w.t, w.store, registryCountKey), label)
		return false
	}
	for _, write := range r.writes {
		if write.construction() {
			continue
		}
		require.Equal(w.t, write.value, qualRegistryValue(w.t, w.store, write.key), label)
	}
	// Retained usage never decreases.
	require.GreaterOrEqual(w.t, binary.BigEndian.Uint64(after), binary.BigEndian.Uint64(budget), label)
	require.GreaterOrEqual(w.t, binary.BigEndian.Uint64(after[8:]), binary.BigEndian.Uint64(budget[8:]), label)
	return true
}

func (w *sp229World) nextEpoch() {
	w.epoch++
	w.header()
}

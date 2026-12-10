package drwa

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/big"
	"math/rand"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/state"
)

// SP2-29 exact-head resource-exhaustion and concentration qualification
// (tracker L58 incl. L38; Plan L623; Part A L2220-2228, L11145).
//
// Every bound below is the EXISTING committed genesis budget: the genesis
// fixture qualStageALimits, written by InitializeProgrammeGenesis into the
// budget-limits record (budgetLimits.go) and read back through
// CommittedBudgetLimits, the read factory/processing/drwaBudgetLimits.go
// compares a node's limits with. The token cap is the existing minimum-genesis
// fixture of this package and of factory/processing (MaxEverTokens 64), read
// back from the committed record. No number is chosen here; none is a
// network value.
//
// Each request runs through production and through the independent model of
// qual_sp229_bounds_world_test.go (sp229World.apply): a refused request must
// leave the whole accounts trie root (DRWA and ordinary accounts alike), the
// journal, the outputs, the budget, the exempt record and the registry count
// exactly as they were.

const csp229GenesisEpoch = 10

// csp229Minimum is the existing minimum-genesis fixture (as in
// qual_sp238_h_action_classes_test.go and
// factory/processing/qual_f1_startup_action_class_identity_test.go), without
// action classes.
func csp229Minimum() *config.DRWAMinimumGenesis {
	return &config.DRWAMinimumGenesis{ProfileDigest: [32]byte{1}, ReleaseDigest: [32]byte{2}, MaxEverTokens: 64, RegistryProofBytes: 1048576}
}

// csp229Genesis is a metachain store created by the product genesis with the
// committed budget, one ordinary account beside it, and the SP2-29 world's
// owners built with the limits read back from the committed record.
type csp229Genesis struct {
	*sp229World
	committed RegistrationResourceLimits
}

func csp229NewGenesis(t *testing.T) *csp229Genesis {
	t.Helper()
	args, backing := qualContainmentArgs(t)
	adb, err := state.NewAccountsDB(args)
	require.NoError(t, err)
	store := &qualNativeStore{AccountsAdapter: adb, backing: backing}
	t.Cleanup(func() { _ = store.Close() })
	input, limits := qualStageAData(t)
	stage, err := PrepareInitialProgrammeGenesis(store, input, limits, csp229Minimum(), &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), csp229GenesisEpoch)
	require.NoError(t, err)
	boundary, err := NewRollbackContainment(store)
	require.NoError(t, err)
	require.NoError(t, boundary.Execute(func() (*vmcommon.VMOutput, error) { return nil, stage() }))
	_, err = store.Commit()
	require.NoError(t, err)
	// An ordinary account beside the DRWA state.
	require.NoError(t, qualContainmentBalance(store, 100))
	_, err = store.Commit()
	require.NoError(t, err)

	committed, err := CommittedBudgetLimits(store)
	require.NoError(t, err)
	require.Equal(t, RegistrationResourceLimits{Records: limits.Records, RetainedBytes: limits.RetainedBytes,
		NewRecordsPerEpoch: limits.NewRecordsPerEpoch}, committed)
	require.NoError(t, CheckCommittedBudgetLimits(store, committed))
	protected, err := newProtectedState(store)
	require.NoError(t, err)
	minimum, err := protected.readMinimumGenesis()
	require.NoError(t, err)
	require.Equal(t, csp229Minimum().MaxEverTokens, minimum.maxEverTokens)

	lim := sp229Limits{recordBytes: limits.RecordBytes, records: committed.Records, bytes: committed.RetainedBytes,
		perEpoch: committed.NewRecordsPerEpoch, maxEver: minimum.maxEverTokens}
	// The model starts from the closed genesis set: its seven records, their
	// bytes counted independently (qualStageASize), charged in the genesis
	// epoch's rate.
	model := sp229NewModel(lim)
	model.count, model.size, model.rateEpoch, model.rate = 7, qualStageASize(input[0].raw), csp229GenesisEpoch, 7
	require.Equal(t, model.budget(), qualRegistryValue(t, store, sp229BudgetKey), "genesis budget record")
	require.Equal(t, sp229ExemptGenesis, qualRegistryValue(t, store, sp229ExemptKey), "genesis exempt record")
	w := &sp229World{t: t, lim: lim, store: store, clock: qualHeaderTimeOwner(t), epoch: csp229GenesisEpoch, time: 1,
		verifier: &sp229Verifier{}, model: model}
	w.build()
	w.header()
	return &csp229Genesis{sp229World: w, committed: committed}
}

// usage is the committed budget record: count, bytes, rate epoch, rate.
func (g *csp229Genesis) usage() (count, size, rateEpoch, rate uint64) {
	b := qualRegistryValue(g.t, g.store, sp229BudgetKey)
	require.Len(g.t, b, 32)
	return binary.BigEndian.Uint64(b), binary.BigEndian.Uint64(b[8:]), binary.BigEndian.Uint64(b[16:]), binary.BigEndian.Uint64(b[24:])
}

// ordinary is the ordinary account's complete observable state.
func (g *csp229Genesis) ordinary() [][]byte {
	account, err := g.store.GetExistingAccount(qualContainmentAddress)
	require.NoError(g.t, err)
	user := account.(state.UserAccountHandler)
	return [][]byte{user.GetBalance().Bytes(), binary.BigEndian.AppendUint64(nil, user.GetNonce()), user.GetRootHash(), user.GetCodeHash()}
}

// refused asserts a fail-closed refusal: production and model both refuse,
// nothing in the trie changes (apply), and the ordinary account is untouched.
func (g *csp229Genesis) refused(r sp229Request, label string) {
	g.t.Helper()
	ordinary := g.ordinary()
	require.False(g.t, g.apply(r, label), label)
	require.Equal(g.t, ordinary, g.ordinary(), label)
}

func csp229IntentFrom(issuer byte, n int) sp229Intent {
	i := sp229IntentFor(n)
	i.body.issuer = bytes.Repeat([]byte{issuer}, 32)
	i.encoded, i.digest, i.id = qualCreationIntentBytes(i.body)
	return i
}

// csp229ScopeSized is scope n with a constitution body of exactly size bytes.
func csp229ScopeSized(n, size int) sp229Scope {
	s := sp229ScopeFor(n)
	s.body = bytes.Repeat([]byte{0x5a}, size)
	s.version = qualScopedHash("VERSION", s.scope, nil, s.body)
	s.d.authority = s.version
	s.value = qualRecordFrame(s.scope, s.d.issuer, s.d.version, s.d.commitment, s.d.authority, binary.BigEndian.AppendUint64(nil, 200))
	return s
}

// csp229Charge is the independent retained-bytes charge of a request whose
// records are all new: each key and value.
func csp229Charge(r sp229Request) uint64 {
	var n uint64
	for _, w := range r.writes {
		n += uint64(len(w.key) + len(w.value))
	}
	return n
}

// csp229Preimage is the independently framed preimage of a scoped-admission
// digest of kind: the largest record an enrollment (VERSION) or a decision
// (ADMISSION) frames.
func csp229Preimage(kind string, fields ...[]byte) []byte {
	return qualRecordFrame(append([][]byte{[]byte("DRWA/SCOPED_ADMISSION/" + kind + "/candidate1"), []byte("fixture-domain")}, fields...)...)
}

// csp229LargestBody is the largest constitution body whose largest framed
// record (the VERSION digest preimage) still fits the committed per-record
// bound.
func csp229LargestBody(recordBytes int) int {
	s := sp229ScopeFor(0)
	for size := recordBytes; size > 0; size-- {
		if len(csp229Preimage("VERSION", s.scope, nil, bytes.Repeat([]byte{0x5a}, size))) <= recordBytes {
			return size
		}
	}
	return 0
}

// Retained records: one submitter fills the committed record bound exactly,
// in an epoch after genesis so that only the record bound can bind (the
// committed per-epoch limit is not below the room left). The request that
// reaches the bound is admitted; every request that would pass it - by this
// submitter or by any other, of every kind - is refused with no effect, after
// a restart and in later epochs as well (records never return).
func TestQualCSP229CommittedRecordsAtBoundAndBoundPlusOne(t *testing.T) {
	g := csp229NewGenesis(t)
	g.epoch++
	g.header()
	count, _, _, _ := g.usage()
	require.Less(t, g.committed.Records-count, g.committed.NewRecordsPerEpoch, "only the record bound can bind in this epoch")
	n := 0
	for g.model.count < g.committed.Records {
		require.True(t, g.apply(sp229OpenIntent(sp229IntentFor(n)), fmt.Sprintf("submitter A intent %d", n)))
		n++
	}
	count, size, _, rate := g.usage()
	require.Equal(t, g.committed.Records, count, "at the bound, admitted")
	require.Less(t, size, g.committed.RetainedBytes)
	require.Less(t, rate, g.committed.NewRecordsPerEpoch)
	t.Logf("records bound %d reached by one submitter with %d intents; bytes %d of %d, rate %d of %d",
		count, n, size, g.committed.RetainedBytes, rate, g.committed.NewRecordsPerEpoch)

	boundPlusOne := func(stage string) {
		g.refused(sp229OpenIntent(sp229IntentFor(n+1000)), stage+": submitter A, one more intent")
		g.refused(sp229OpenIntent(csp229IntentFrom(0x33, 1)), stage+": submitter B, one intent")
		g.refused(sp229Enroll(sp229ScopeFor(n+1000)), stage+": a permissionless scope enrollment")
		g.refused(sp229Register(sp229IntentFor(0)), stage+": registration of a retained OPEN intent")
	}
	boundPlusOne("at the bound")
	g.restart()
	boundPlusOne("after restart")
	g.nextEpoch()
	boundPlusOne("next epoch")
	count, _, _, _ = g.usage()
	require.Equal(t, g.committed.Records, count)
}

// Retained bytes: permissionless scope enrollments of the largest framed
// body fill the committed byte bound; the last enrollment is sized to the
// exact remaining room. One byte more than the room is refused with no
// effect; the exact room is admitted; then every request is refused. The
// record and per-epoch bounds keep room throughout, so bytes alone bind.
func TestQualCSP229CommittedBytesAtBoundAndBoundPlusOne(t *testing.T) {
	g := csp229NewGenesis(t)
	g.epoch++
	g.header()
	largest := csp229LargestBody(g.lim.recordBytes)
	require.Positive(t, largest)
	charge := func(n, size int) uint64 { return csp229Charge(sp229Enroll(csp229ScopeSized(n, size))) }
	n := 0
	most := charge(0, largest)
	for g.committed.RetainedBytes-g.model.size >= 2*most {
		require.True(t, g.apply(sp229Enroll(csp229ScopeSized(n, largest)), fmt.Sprintf("largest enrollment %d", n)))
		n++
	}
	remaining := g.committed.RetainedBytes - g.model.size
	// Two last enrollments whose charges sum to the exact room; the second is
	// below the largest body so that one byte more is a byte-bound probe, not
	// a per-record probe.
	first, second := -1, -1
	for a := largest; a > 0 && first < 0; a-- {
		ca := charge(n, a)
		if ca >= remaining {
			continue
		}
		for b := largest - 1; b > 0; b-- {
			if charge(n+1, b) == remaining-ca && charge(n+1, b+1) > remaining-ca {
				first, second = a, b
				break
			}
		}
	}
	require.Positive(t, first, "the room %d is reachable by two enrollments", remaining)
	require.True(t, g.apply(sp229Enroll(csp229ScopeSized(n, first)), "next to last enrollment"))
	room := g.committed.RetainedBytes - g.model.size
	require.Equal(t, room, charge(n+1, second))
	over := csp229ScopeSized(n+1, second+1)
	require.Greater(t, csp229Charge(sp229Enroll(over)), room)
	g.refused(sp229Enroll(over), "bound+1: one byte more than the room")
	require.True(t, g.apply(sp229Enroll(csp229ScopeSized(n+1, second)), "the exact room"))
	count, size, _, rate := g.usage()
	require.Equal(t, g.committed.RetainedBytes, size, "at the bound, admitted")
	require.Less(t, count, g.committed.Records)
	require.Less(t, rate, g.committed.NewRecordsPerEpoch)
	t.Logf("bytes bound %d reached with %d enrollments; records %d of %d, rate %d of %d",
		size, n+2, count, g.committed.Records, rate, g.committed.NewRecordsPerEpoch)
	g.refused(sp229Enroll(csp229ScopeSized(n+2, 1)), "bound+1: the smallest enrollment")
	g.refused(sp229OpenIntent(sp229IntentFor(1)), "bound+1: an intent")
	g.refused(sp229OpenIntent(csp229IntentFrom(0x33, 1)), "bound+1: another submitter's intent")
	g.restart()
	g.nextEpoch()
	g.refused(sp229OpenIntent(sp229IntentFor(2)), "bound+1 after restart in the next epoch")
}

// Per-epoch records: at the committed budget the per-epoch limit equals the
// record limit and the genesis records are charged in the genesis epoch, so
// in that epoch the two bounds are reached by the same request. The request
// reaching both is admitted; the next is refused with no effect; the next
// epoch does not reopen capacity, because the record bound stays reached.
// (The per-epoch bound alone, below the record bound, cannot be reached at
// this committed budget; with fixture limits taken from the model's need it
// is proven by TestQualSP229EachLimitBelowAtAbove/*/perEpoch/* and
// TestQualSP229ExhaustionOfEachDimension/perEpoch.)
func TestQualCSP229CommittedPerEpochAtBoundAndBoundPlusOne(t *testing.T) {
	g := csp229NewGenesis(t)
	require.Equal(t, g.committed.Records, g.committed.NewRecordsPerEpoch)
	_, _, rateEpoch, rate := g.usage()
	require.Equal(t, uint64(csp229GenesisEpoch), rateEpoch)
	n := 0
	for g.model.rate < g.committed.NewRecordsPerEpoch {
		require.True(t, g.apply(sp229OpenIntent(sp229IntentFor(n)), fmt.Sprintf("genesis-epoch intent %d", n)))
		n++
	}
	count, _, rateEpoch, rate := g.usage()
	require.Equal(t, uint64(csp229GenesisEpoch), rateEpoch)
	require.Equal(t, g.committed.NewRecordsPerEpoch, rate, "at the per-epoch bound, admitted")
	require.Equal(t, g.committed.Records, count)
	g.refused(sp229OpenIntent(sp229IntentFor(n)), "bound+1 in the genesis epoch")
	g.refused(sp229Enroll(sp229ScopeFor(n)), "bound+1 enrollment in the genesis epoch")
	g.nextEpoch()
	g.refused(sp229OpenIntent(sp229IntentFor(n+1)), "next epoch: the record bound still holds")
}

// Per-record bytes: the committed record bound (qualStageALimits.RecordBytes)
// is the work bound of one request - no record larger than it is framed,
// hashed or retained. The largest record a permissionless scope enrollment
// frames is its VERSION digest preimage; a decision's is its ADMISSION digest
// preimage. Exactly the bound is admitted; one byte more is refused before
// any write. (The intent's payload preimage is covered at the fixture bound
// by TestQualSP229RecordBytesBelowAtAbove.)
func TestQualCSP229CommittedRecordBytesAtBoundAndBoundPlusOne(t *testing.T) {
	t.Run("enrollment version record", func(t *testing.T) {
		g := csp229NewGenesis(t)
		largest := csp229LargestBody(g.lim.recordBytes)
		at, over := csp229ScopeSized(1, largest), csp229ScopeSized(2, largest+1)
		require.Len(t, csp229Preimage("VERSION", at.scope, nil, at.body), g.lim.recordBytes)
		require.Len(t, csp229Preimage("VERSION", over.scope, nil, over.body), g.lim.recordBytes+1)
		require.Less(t, len(sp229Enroll(at).writes[0].value), g.lim.recordBytes, "the retained record is smaller than its preimage")
		ordinary, root := g.ordinary(), g.root()
		// The model has no per-record rule: the refusal is asserted directly.
		require.ErrorIs(t, sp229Enroll(over).run(g.sp229World), errInvalidRegistrationRecord, "bound+1")
		require.Equal(t, root, g.root())
		require.Zero(t, g.store.JournalLen())
		require.Equal(t, ordinary, g.ordinary())
		require.True(t, g.apply(sp229Enroll(at), "at the bound"))
	})
	t.Run("decision record", func(t *testing.T) {
		g := csp229NewGenesis(t)
		s := sp229ScopeFor(1)
		require.True(t, g.apply(sp229Enroll(s), "enroll"))
		base := len(s.value) - len(s.d.commitment)
		sized := func(commitment int) sp229Scope {
			c := s
			c.d.commitment = bytes.Repeat([]byte{0x6b}, commitment)
			c.value = qualRecordFrame(c.scope, c.d.issuer, c.d.version, c.d.commitment, c.d.authority, binary.BigEndian.AppendUint64(nil, 200))
			return c
		}
		preimage := func(c sp229Scope) []byte { return csp229Preimage("ADMISSION", c.value) }
		size := g.lim.recordBytes - base
		for len(preimage(sized(size))) > g.lim.recordBytes {
			size--
		}
		at, over := sized(size), sized(size+1)
		require.Len(t, preimage(at), g.lim.recordBytes)
		require.Len(t, preimage(over), g.lim.recordBytes+1)
		ordinary, root, journal := g.ordinary(), g.root(), g.store.JournalLen()
		require.ErrorIs(t, sp229Decide(over).run(g.sp229World), errInvalidRegistrationRecord, "bound+1")
		require.Equal(t, root, g.root())
		require.Equal(t, journal, g.store.JournalLen())
		require.Equal(t, ordinary, g.ordinary())
		require.True(t, g.apply(sp229Decide(at), "at the bound"))
	})
}

// Permanent token cap: the committed cap of the minimum genesis, through the
// registry's own registration (its member, ordinal entry and count are
// outside the retained budget and bounded by the cap alone). The cap-th
// registration is admitted; the next is refused before the creator runs,
// with no effect. A budget-charged registration is then refused by the cap
// while pre-registration work keeps being served and stays bounded by the
// committed budget, ending in refusal (Part A L2224 "Bound pre-registration
// activity even when token registry capacity is exhausted").
func TestQualCSP229CommittedTokenCapAtBoundAndBoundPlusOne(t *testing.T) {
	g := csp229NewGenesis(t)
	register := func(k int, called *bool) error {
		return g.registration.RegisterToken(func(accounts state.AccountsAdapter) ([]byte, *vmcommon.VMOutput, error) {
			*called = true
			return qualRegistrationCreator(t, fmt.Sprintf("CAP-%06x", k))(accounts)
		})
	}
	budget := bytes.Clone(qualRegistryValue(t, g.store, sp229BudgetKey))
	for k := 0; uint64(k) < g.lim.maxEver; k++ {
		called := false
		require.NoError(t, register(k, &called), "registration %d", k)
	}
	require.Equal(t, g.lim.maxEver, binary.BigEndian.Uint64(qualRegistryValue(t, g.store, registryCountKey)), "at the cap, admitted")
	require.Equal(t, budget, qualRegistryValue(t, g.store, sp229BudgetKey), "the registry is outside the retained budget")
	_, err := g.store.Commit()
	require.NoError(t, err)
	g.model.tokens = g.lim.maxEver

	root, journal, ordinary := g.root(), g.store.JournalLen(), g.ordinary()
	called := false
	require.ErrorIs(t, register(int(g.lim.maxEver), &called), ErrInvalidRegistryRegistration, "cap+1")
	require.False(t, called, "refused before the creator runs")
	require.Equal(t, root, g.root())
	require.Equal(t, journal, g.store.JournalLen())
	require.Equal(t, ordinary, g.ordinary())
	require.Equal(t, g.lim.maxEver, binary.BigEndian.Uint64(qualRegistryValue(t, g.store, registryCountKey)))

	g.epoch++
	g.header()
	first := sp229IntentFor(0)
	require.True(t, g.apply(sp229OpenIntent(first), "intent after the cap"))
	g.refused(sp229Register(first), "budget-charged registration after the cap")
	served := 0
	for n := 1; g.model.count < g.committed.Records; n++ {
		require.True(t, g.apply(sp229OpenIntent(sp229IntentFor(n)), "pre-registration after the cap"))
		served++
		require.Less(t, served, int(g.committed.Records))
	}
	g.refused(sp229OpenIntent(sp229IntentFor(10000)), "pre-registration after the cap and the budget")
	g.refused(sp229Enroll(sp229ScopeFor(10000)), "enrollment after the cap and the budget")
	t.Logf("token cap %d; %d pre-registration intents served after it before the record bound %d", g.lim.maxEver, served+1, g.committed.Records)
}

// Concentration and arrival order at the committed budget. Three submitters
// ask for more than the budget holds: A a flood of intents, B intents, C
// permissionless scope enrollments. Under every order: no aggregate bound is
// passed; each request is admitted whole or refused with no effect (apply);
// the same order gives the same state. One submitter arriving first takes
// the whole shared capacity and no more (Part A L2228: no reserved share),
// and the others are then refused - no submitter and no order obtains
// capacity beyond the committed bound.
func TestQualCSP229CommittedConcentrationAndArrivalOrder(t *testing.T) {
	type ask struct {
		who string
		r   sp229Request
	}
	build := func() []ask {
		var all []ask
		for n := 0; n < 100; n++ {
			all = append(all, ask{"A", sp229OpenIntent(csp229IntentFrom(0x11, n))})
		}
		for n := 0; n < 20; n++ {
			all = append(all, ask{"B", sp229OpenIntent(csp229IntentFrom(0x33, n))})
			all = append(all, ask{"C", sp229Enroll(sp229ScopeFor(n + 1))})
		}
		return all
	}
	run := func(order []int) ([]byte, map[string]uint64) {
		g := csp229NewGenesis(t)
		g.epoch++
		g.header()
		all := build()
		taken := map[string]uint64{}
		for _, index := range order {
			a := all[index]
			before := g.model.count
			if g.apply(a.r, fmt.Sprintf("%s request %d", a.who, index)) {
				taken[a.who] += g.model.count - before
			}
			count, size, _, rate := g.usage()
			require.LessOrEqual(t, count, g.committed.Records)
			require.LessOrEqual(t, size, g.committed.RetainedBytes)
			require.LessOrEqual(t, rate, g.committed.NewRecordsPerEpoch)
		}
		count, _, _, _ := g.usage()
		require.Equal(t, count-7, taken["A"]+taken["B"]+taken["C"], "every retained record is a submitter's request")
		g.refused(sp229OpenIntent(csp229IntentFrom(0x44, 0)), "a fresh submitter after the run")
		return g.root(), taken
	}
	all := build()
	identity := make([]int, len(all))
	for i := range identity {
		identity[i] = i
	}
	// Submitter A first: A takes the whole room left after genesis.
	_, taken := run(identity)
	require.Equal(t, csp229NewGenesis(t).committed.Records-7, taken["A"])
	require.Zero(t, taken["B"]+taken["C"])
	rng := rand.New(rand.NewSource(229))
	for trial := 0; trial < 6; trial++ {
		order := rng.Perm(len(all))
		first, takenFirst := run(order)
		second, takenSecond := run(order)
		require.Equal(t, first, second, "the same order gives the same state")
		require.Equal(t, takenFirst, takenSecond)
		t.Logf("order %d: records taken A=%d B=%d C=%d", trial, takenFirst["A"], takenFirst["B"], takenFirst["C"])
	}
}

// The ordinary account after exhaustion: an ordinary balance move and nonce
// increment on the exhausted committed budget commit as upstream does and
// charge nothing to the budget.
func TestQualCSP229OrdinaryAccountOnExhaustedCommittedBudget(t *testing.T) {
	g := csp229NewGenesis(t)
	g.epoch++
	g.header()
	for n := 0; g.model.count < g.committed.Records; n++ {
		require.True(t, g.apply(sp229OpenIntent(sp229IntentFor(n)), "fill"))
	}
	budget, exempt := bytes.Clone(qualRegistryValue(t, g.store, sp229BudgetKey)), bytes.Clone(qualRegistryValue(t, g.store, sp229ExemptKey))
	account, err := g.store.LoadAccount(qualContainmentAddress)
	require.NoError(t, err)
	user := account.(state.UserAccountHandler)
	require.NoError(t, user.SubFromBalance(big.NewInt(7)))
	user.IncreaseNonce(1)
	require.NoError(t, g.store.SaveAccount(user))
	other, err := g.store.LoadAccount(bytes.Repeat([]byte{0xb0}, 32))
	require.NoError(t, err)
	receiver := other.(state.UserAccountHandler)
	require.NoError(t, receiver.AddToBalance(big.NewInt(7)))
	require.NoError(t, g.store.SaveAccount(receiver))
	_, err = g.store.Commit()
	require.NoError(t, err)
	account, err = g.store.GetExistingAccount(qualContainmentAddress)
	require.NoError(t, err)
	require.Equal(t, big.NewInt(93), account.(state.UserAccountHandler).GetBalance())
	require.Equal(t, uint64(1), account.(state.UserAccountHandler).GetNonce())
	account, err = g.store.GetExistingAccount(bytes.Repeat([]byte{0xb0}, 32))
	require.NoError(t, err)
	require.Equal(t, big.NewInt(7), account.(state.UserAccountHandler).GetBalance())
	require.Equal(t, budget, qualRegistryValue(t, g.store, sp229BudgetKey))
	require.Equal(t, exempt, qualRegistryValue(t, g.store, sp229ExemptKey))
	require.Equal(t, g.committed.Records, binary.BigEndian.Uint64(budget))
}

// Permissionless scope enrollment (tracker L58, ledger L38) through the
// native processor: the independent record/byte arithmetic of
// TestQualF4SP229NativeEnrolmentBudgetBoundary (which proves the record
// bound there) applied to the retained-byte and per-epoch bounds. Exactly the
// enrolment's need is admitted; one less refuses it as an ordinary denial
// with nothing retained and the budget unchanged, and the sender's account
// changes exactly as for another ordinary denial of the same transaction
// (three arguments): the resource refusal adds no ordinary-account effect.
func TestQualCSP229NativeEnrolmentBytesAndEpochBoundary(t *testing.T) {
	key := []byte(scopedAdmissionPrefix + "budget")
	type observed struct {
		balance []byte
		nonce   uint64
	}
	sender := func(e *sp238Enrol) observed {
		account, err := e.w.store.LoadAccount(e.w.tx.SndAddr)
		require.NoError(t, err)
		user := account.(state.UserAccountHandler)
		return observed{user.GetBalance().Bytes(), user.GetNonce()}
	}
	// The reference ordinary denial and its effect on the sender.
	reference := sp238EnrolNew(t, sp238EnrolOptions{call: func(_ *sp238Enrol, a [][]byte) [][]byte { return a[:3] }})
	reference.arm(3000000)
	referenceBefore := sender(reference)
	code, err := reference.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.UserError, code)
	referenceAfter := sender(reference)

	for _, dimension := range []string{"retained bytes", "new records per epoch"} {
		for _, admitted := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/admitted=%t", dimension, admitted), func(t *testing.T) {
				e := sp238EnrolNew(t, sp238EnrolOptions{})
				e.arm(3000000)
				before := bytes.Clone(e.system(key))
				require.Len(t, before, 32)
				planned := map[string][]byte{}
				for i, body := range [][]byte{e.appointment.admission, e.appointment.independent} {
					purpose := []string{"REGISTER_TOKEN_ADMISSION", "REGISTER_TOKEN"}[i]
					version := qualScopedHash("VERSION", e.scope, nil, body)
					planned[string(append([]byte(scopedAdmissionPrefix+"current@"), qualScopedHash("SCOPE", e.scope, []byte(purpose))...))] =
						qualRecordFrame(e.scope, version)
					planned[string(append([]byte(scopedAdmissionPrefix+"version@"), version...))] = qualRecordFrame(e.scope, nil, body)
				}
				require.Len(t, planned, 4)
				increase := uint64(0)
				for k, val := range planned {
					require.Empty(t, e.system([]byte(k)))
					increase += uint64(len(k) + len(val))
				}
				// The record bound keeps room; the probed bound is exact.
				limits := RegistrationResourceLimits{
					Records:            binary.BigEndian.Uint64(before) + uint64(len(planned)) + 1,
					RetainedBytes:      binary.BigEndian.Uint64(before[8:]) + increase,
					NewRecordsPerEpoch: uint64(len(planned)),
				}
				if dimension == "retained bytes" {
					limits.NewRecordsPerEpoch++
				} else {
					limits.RetainedBytes++
				}
				if !admitted {
					if dimension == "retained bytes" {
						limits.RetainedBytes--
					} else {
						limits.NewRecordsPerEpoch--
					}
				}
				e.ingress.args.Limits = limits
				senderBefore := sender(e)
				code, err := e.run()
				require.NoError(t, err)
				after := e.system(key)
				if admitted {
					require.Equal(t, vmcommon.Ok, code)
					require.Equal(t, binary.BigEndian.Uint64(before)+4, binary.BigEndian.Uint64(after))
					require.Equal(t, binary.BigEndian.Uint64(before[8:])+increase, binary.BigEndian.Uint64(after[8:]))
					require.Equal(t, uint64(4), binary.BigEndian.Uint64(after[24:]))
					for k, val := range planned {
						require.Equal(t, val, e.system([]byte(k)))
					}
					return
				}
				require.Equal(t, vmcommon.UserError, code)
				require.Equal(t, before, after, "nothing charged")
				for k := range planned {
					require.Empty(t, e.system([]byte(k)), "nothing retained")
				}
				for _, head := range e.heads() {
					require.Empty(t, head)
				}
				require.Equal(t, referenceBefore, senderBefore)
				require.Equal(t, referenceAfter, sender(e), "the sender as after another ordinary denial")
			})
		}
	}
}

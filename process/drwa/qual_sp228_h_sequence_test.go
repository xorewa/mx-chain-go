package drwa

import (
	"fmt"
	"math/rand"
	"sort"
	"testing"

	"github.com/stretchr/testify/require"
)

// sp228ModelEntry is one live action in the model below.
type sp228ModelEntry struct {
	protected       bool
	status          string
	targets         []string
	earliest, until uint64
}

// One model of the partition and of protected admission together (brief item
// 8), written from the clauses and the adopted matrix and not from the
// product: a token's set holds at most `ordinary` ordinary and `protected`
// protected live actions; a recovery is admitted when its loss set has a row
// and it shares no target with, needs no signer under, and recovers no signer
// of a live recovery; an action is authorized and started only inside its
// window and in that order; an unstarted action leaves at or after its end
// and a started one never. The product is driven by generated sequences of
// proposals, authorizations, starts, expiries and time steps, and after every
// operation its answer and the token's set are compared with the model's.
func TestQualSP228HSequencesEqualTheModel(t *testing.T) {
	recoveries := [][]string{{scopedIRA}, {scopedCDA}, {scopedFCA}, {scopedEA}, {scopedSA}, {scopedATA},
		{scopedPA}, {scopedPR}, {scopedPA, scopedPR}, {scopedIPAA}, {scopedCDA, scopedFCA}}
	signers := func(targets []string) map[string]bool {
		row, _ := sp228Matrix(targets, true)
		out := map[string]bool{row.proposer: true, row.admission: true}
		for _, role := range row.execution {
			out[role] = true
		}
		return out
	}
	const total, ordinary, protected = 5, 3, 2
	operations, admitted, refused := 0, 0, 0
	for seed := int64(1); seed <= 12; seed++ {
		random := rand.New(rand.NewSource(seed))
		w := sp228WorldNew(t, total, ordinary, protected)
		model := map[string]*sp228ModelEntry{}
		var order []string
		count := func(category bool) int {
			n := 0
			for _, e := range model {
				if e.protected == category {
					n++
				}
			}
			return n
		}
		compare := func(step string) {
			var wantOrdinary, wantProtected []string
			for id, e := range model {
				if e.protected {
					wantProtected = append(wantProtected, id)
				} else {
					wantOrdinary = append(wantOrdinary, id)
				}
			}
			sort.Strings(wantOrdinary)
			sort.Strings(wantProtected)
			got := w.occupancy(sp228Token)
			require.Equal(t, wantOrdinary, got.ordinary, "%s: ordinary members", step)
			require.Equal(t, wantProtected, got.protected, "%s: protected members", step)
		}
		answer := func(step string, want bool, err, expected error, before []byte, journal int) {
			operations++
			if want {
				admitted++
				require.NoError(t, err, step)
			} else {
				refused++
				require.ErrorIs(t, err, expected, step)
				root, rootErr := w.store.RootHash()
				require.NoError(t, rootErr)
				require.Equal(t, before, root, step)
				require.Equal(t, journal, w.store.JournalLen(), step)
			}
			compare(step)
		}
		pick := func() (string, *sp228ModelEntry) {
			if len(order) == 0 {
				return "", nil
			}
			id := order[random.Intn(len(order))]
			return id, model[id]
		}
		for i := 0; i < 70; i++ {
			step := fmt.Sprintf("seed %d step %d at %d", seed, i, w.now)
			before, rootErr := w.store.RootHash()
			require.NoError(t, rootErr)
			journal := w.store.JournalLen()
			switch random.Intn(7) {
			case 0: // time moves on
				w.at(w.now + uint64(1+random.Intn(9)))
			case 1: // an ordinary proposal
				want := count(false) < ordinary
				id, err := w.ordinaryProposal(sp228Token)
				if err == nil {
					model[string(id)] = &sp228ModelEntry{status: "PROPOSED", earliest: w.now + 5, until: w.now + 20}
					order = append(order, string(id))
				}
				answer(step+": ordinary proposal", want, err, errGovernedActionRecord, before, journal)
			case 2, 3: // a recovery proposal
				targets := recoveries[random.Intn(len(recoveries))]
				high := random.Intn(2) == 0
				row, supported := sp228Matrix(targets, high)
				want := supported && count(true) < protected
				if want {
					mine := signers(targets)
					for _, e := range model {
						if !e.protected {
							continue
						}
						theirs := signers(e.targets)
						for _, target := range targets {
							want = want && !theirs[target]
							for _, other := range e.targets {
								want = want && target != other
							}
						}
						for _, other := range e.targets {
							want = want && !mine[other]
						}
					}
				}
				p := w.proposal(sp228Recovery, sp228Token, sp228RecoveryPayload(targets...))
				w.claim(p, high, targets...)
				proposer, admitter := row.proposer, row.admission
				if !supported {
					proposer, admitter = scopedPR, scopedPA
				}
				id, err := w.submit(p, w.admission(p, proposer, admitter))
				if err == nil {
					model[string(id)] = &sp228ModelEntry{protected: true, status: "PROPOSED", targets: targets, earliest: w.now + 5, until: w.now + 20}
					order = append(order, string(id))
				}
				answer(fmt.Sprintf("%s: recovery of %v", step, targets), want, err, errGovernedActionRecord, before, journal)
			case 4: // authorization
				id, e := pick()
				if e == nil {
					continue
				}
				eligibleStatus := e.status == "PROPOSED" || e.status == "EXECUTABLE"
				want := eligibleStatus && w.now >= e.earliest && w.now < e.until
				expected := errGovernedActionRecord
				if eligibleStatus {
					expected = errGovernedActionTime
				}
				certificates := []byte("ordinary class certificates")
				if e.protected {
					row, _ := sp228Matrix(e.targets, w.high[id])
					certificates = w.execution([]byte(id), row.execution...)
				}
				err := w.g.authorize(w.ctx, []byte(id), certificates)
				if err == nil {
					e.status = "EXECUTABLE"
					w.status[id] = "EXECUTABLE"
				}
				answer(step+": authorization", want, err, expected, before, journal)
			case 5: // start
				id, e := pick()
				if e == nil {
					continue
				}
				want := e.status == "EXECUTABLE" && w.now >= e.earliest && w.now < e.until
				expected := errGovernedActionRecord
				if e.status == "EXECUTABLE" {
					expected = errGovernedActionTime
				}
				err := w.g.start(w.ctx, []byte(id), []byte("class owner start"))
				if err == nil {
					e.status = "IN_PROGRESS"
					w.status[id] = "IN_PROGRESS"
				}
				answer(step+": start", want, err, expected, before, journal)
			default: // expiry
				id, e := pick()
				if e == nil {
					continue
				}
				eligibleStatus := e.status == "PROPOSED" || e.status == "EXECUTABLE"
				want := eligibleStatus && w.now >= e.until
				expected := errGovernedActionRecord
				if eligibleStatus {
					expected = errGovernedActionTime
				}
				err := w.expire([]byte(id))
				if err == nil {
					delete(model, id)
					for k, held := range order {
						if held == id {
							order = append(order[:k], order[k+1:]...)
							break
						}
					}
				}
				answer(step+": expiry", want, err, expected, before, journal)
			}
		}
	}
	t.Logf("SP2-28_SEQUENCE_MODEL operations=%d admitted=%d refused=%d differences=0", operations, admitted, refused)
	require.Greater(t, admitted, 100)
	require.Greater(t, refused, 100)
}

package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

var sp228Roles = []string{scopedPA, scopedPR, scopedSA, scopedATA, scopedEA, scopedIPAA, scopedCDA, scopedFCA, scopedIRA}

func sp228Subsets(maximum int) [][]string {
	var out [][]string
	for mask := 1; mask < 1<<len(sp228Roles); mask++ {
		var set []string
		for i, role := range sp228Roles {
			if mask&(1<<i) != 0 {
				set = append(set, role)
			}
		}
		if len(set) <= maximum {
			out = append(out, set)
		}
	}
	return out
}

// The independent expected model of the role rows (brief item 8): the literal
// matrix of the proposal document against the product's row selection, over
// every set of one to three lost roles, both impact classes, and the malformed
// sets (a repeated role, an unknown role, none).
func TestQualSP228HRecoveryRowsEqualTheMatrix(t *testing.T) {
	compared, supported := 0, 0
	for _, lost := range sp228Subsets(3) {
		for _, high := range []bool{false, true} {
			want, admitted := sp228Matrix(lost, high)
			for _, order := range [][]string{lost, reversed(lost)} {
				got, err := scopedRecoveryRowFor(order, high)
				compared++
				if !admitted {
					require.ErrorIs(t, err, errInvalidAuthoritySignatures, "%v high=%v", order, high)
					continue
				}
				supported++
				require.NoError(t, err, "%v high=%v", order, high)
				require.Equal(t, want.proposer, got.proposer, "%v high=%v", order, high)
				require.Equal(t, want.admission, got.admission, "%v high=%v", order, high)
				require.Equal(t, want.execution, got.execution, "%v high=%v", order, high)
				// No row lets a target sign, and no role fills two slots.
				seen := map[string]bool{}
				for _, role := range got.execution {
					require.False(t, seen[role])
					seen[role] = true
				}
				for _, target := range order {
					require.False(t, seen[target] || got.proposer == target || got.admission == target)
				}
				require.NotEqual(t, got.proposer, got.admission)
			}
		}
	}
	for _, malformed := range [][]string{nil, {}, {scopedPA, scopedPA}, {scopedIRA, scopedIRA}, {"Another Authority"}, {""}} {
		_, err := scopedRecoveryRowFor(malformed, false)
		require.ErrorIs(t, err, errInvalidAuthoritySignatures, "%v", malformed)
		compared++
	}
	t.Logf("SP2-28_MODEL rows compared=%d supported=%d differences=0", compared, supported)
}

func reversed(in []string) []string {
	out := append([]string(nil), in...)
	sort.Sort(sort.Reverse(sort.StringSlice(out)))
	return out
}

// Case 3: multiple role losses (A1564). For every set of one or two lost
// roles and both impact classes, on a fresh world: where the matrix has a row,
// only its proposer and its admission role admit the recovery, and only its
// execution floor authorizes it; where it has none, nothing is admitted.
func TestQualSP228HEveryLossSetFollowsItsRow(t *testing.T) {
	admitted, noPath := 0, 0
	for _, lost := range sp228Subsets(2) {
		for _, high := range []bool{false, true} {
			name := fmt.Sprintf("%s high=%v", strings.Join(lost, "+"), high)
			w := sp228WorldNew(t, 4, 2, 2)
			p := w.proposal(sp228Recovery, sp228Token, sp228RecoveryPayload(lost...))
			id := w.claim(p, high, lost...)
			row, supported := sp228Matrix(lost, high)
			if !supported {
				noPath++
				for _, pair := range [][2]string{{scopedPR, scopedPA}, {scopedPA, scopedSA}, {scopedSA, scopedATA}, {scopedPR, scopedSA}} {
					w.refused(name, errGovernedActionRecord, func() error { _, err := w.submit(p, w.admission(p, pair[0], pair[1])); return err })
				}
				w.expect(sp228Token, nil, nil)
				continue
			}
			admitted++
			for _, role := range sp228Roles {
				if role != row.proposer {
					w.refused(name+": proposal by "+role, errInvalidAuthoritySignatures, func() error { _, err := w.submit(p, w.admission(p, role, row.admission)); return err })
				}
				if role != row.admission {
					w.refused(name+": admission by "+role, errInvalidAuthoritySignatures, func() error { _, err := w.submit(p, w.admission(p, row.proposer, role)); return err })
				}
			}
			got, err := w.submit(p, w.admission(p, row.proposer, row.admission))
			require.NoError(t, err, name)
			require.Equal(t, id, got)
			w.expect(sp228Token, nil, [][]byte{id})

			w.at(105)
			short := row.execution[:len(row.execution)-1]
			w.refused(name+": the floor without its last role", errGovernedActionRecord, func() error { return w.g.authorize(w.ctx, id, w.execution(id, short...)) })
			if !high && len(lost) == 1 && lost[0] != scopedPA && lost[0] != scopedPR {
				extra, _ := sp228Matrix(lost, true)
				w.refused(name+": the high-impact floor for an ordinary recovery", errGovernedActionRecord, func() error { return w.g.authorize(w.ctx, id, w.execution(id, extra.execution...)) })
			}
			require.NoError(t, w.g.authorize(w.ctx, id, w.execution(id, row.execution...)), name)
			r, _, _, err := w.g.load(id)
			require.NoError(t, err)
			require.Equal(t, "EXECUTABLE", r.status)
		}
	}
	t.Logf("SP2-28_LOSS_SETS admitted=%d no_path=%d", admitted, noPath)
	require.Equal(t, 18, admitted, "six single operational targets, PA, PR and PA+PR, each in both impact classes")
}

// A lost Program Administration is recovered first: while its recovery is
// live, the recovery of another role that needs PA's signature is not
// admitted. When the first has left the set, the second is.
func TestQualSP228HRecoveryOfASignerComesFirst(t *testing.T) {
	w := sp228WorldNew(t, 4, 2, 2)
	first, err := w.recover(sp228Token, false, scopedPA)
	require.NoError(t, err)
	w.refused("a recovery signed by the role under recovery", errGovernedActionRecord, func() error { _, e := w.recover(sp228Token, false, scopedIRA); return e })
	w.expect(sp228Token, nil, [][]byte{first})
	w.at(120)
	require.NoError(t, w.expire(first))
	second, err := w.recover(sp228Token, false, scopedIRA)
	require.NoError(t, err)
	w.expect(sp228Token, nil, [][]byte{second})
}

// Case 4: bounded nested recovery (A1554-1555, A1565), in the flat shape of
// decision entry 43, D7. For every ordered pair of supported recoveries of one
// token: the second is admitted exactly when the model allows it, which is
// when the two name no common target and neither needs a signature of a role
// the other recovers. Capacity is not the limit here (four protected slots).
func TestQualSP228HFlatShapeForEveryPairOfRecoveries(t *testing.T) {
	type recovery struct{ targets []string }
	var supported []recovery
	for _, lost := range sp228Subsets(2) {
		if _, ok := sp228Matrix(lost, true); ok {
			supported = append(supported, recovery{lost})
		}
	}
	require.Len(t, supported, 9)
	signers := func(targets []string) map[string]bool {
		row, _ := sp228Matrix(targets, true)
		out := map[string]bool{row.proposer: true, row.admission: true}
		for _, role := range row.execution {
			out[role] = true
		}
		return out
	}
	together, refused := 0, 0
	for _, a := range supported {
		for _, b := range supported {
			allowed := true
			for _, target := range b.targets {
				allowed = allowed && !signers(a.targets)[target]
				for _, other := range a.targets {
					allowed = allowed && target != other
				}
			}
			for _, target := range a.targets {
				allowed = allowed && !signers(b.targets)[target]
			}
			w := sp228WorldNew(t, 6, 2, 4)
			first, err := w.recover(sp228Token, false, a.targets...)
			require.NoError(t, err)
			name := fmt.Sprintf("%v then %v", a.targets, b.targets)
			if !allowed {
				refused++
				w.refused(name, errGovernedActionRecord, func() error { _, e := w.recover(sp228Token, false, b.targets...); return e })
				w.expect(sp228Token, nil, [][]byte{first})
				// The same second recovery on another token of the programme
				// is its own aggregate and is not held back by this one.
				_, err = w.recover(sp228Other, false, b.targets...)
				require.NoError(t, err, name+" on another token")
				continue
			}
			together++
			second, err := w.recover(sp228Token, false, b.targets...)
			require.NoError(t, err, name)
			w.expect(sp228Token, nil, [][]byte{first, second})
		}
	}
	t.Logf("SP2-28_FLAT pairs=%d together=%d refused=%d", len(supported)*len(supported), together, refused)
	require.Equal(t, 12, together, "only the Emergency authority and the three decision-writer roles, which sign in no row of each other, are recovered side by side")
}

// The protected state share (decision entry 43, D9): the live protected
// entries of a token, read from the aggregate, may not retain more than the
// share. With a share that holds one recovery and not two, the second is
// refused though a slot is free, and admitted once the first has left.
func TestQualSP228HProtectedStateShare(t *testing.T) {
	w := sp228WorldNew(t, 4, 2, 2)
	first, err := w.recover(sp228Token, false, scopedIRA)
	require.NoError(t, err)
	_, key, value, err := w.g.load(first)
	require.NoError(t, err)
	one := uint64(len(key) + len(value))
	w.share = one + one/2
	_, _, err = w.boundary.Commit()
	require.NoError(t, err)
	w.open()
	w.refused("a second recovery beyond the share", errGovernedActionRecord, func() error { _, e := w.recover(sp228Token, false, scopedCDA); return e })
	w.at(120)
	require.NoError(t, w.expire(first))
	_, err = w.recover(sp228Token, false, scopedCDA)
	require.NoError(t, err)
	t.Logf("SP2-28_MEASURE one protected recovery entry retains %d bytes (action key and record, test body)", one)
}

// Case 5: cross-programme isolation (A1565). Filling both parts of one token
// of one programme changes nothing for another programme or another token,
// and evidence made for one programme's action admits nothing for another's.
func TestQualSP228HProgrammesAndTokensAreIsolated(t *testing.T) {
	w := sp228WorldNew(t, 4, 2, 2)
	// The other token belongs to another programme.
	w.programme[sp228Other] = []byte("another programme")
	otherKey := string(append([]byte(governedActionPrefix+"active@"), qualRecordFrame([]byte("n"), []byte(sp228Other))...))
	before := qualRegistryValue(t, w.store, otherKey)
	var ordinary, protected [][]byte
	for i := 0; i < 2; i++ {
		id, err := w.ordinaryProposal(sp228Token)
		require.NoError(t, err)
		ordinary = append(ordinary, id)
	}
	for _, target := range []string{scopedIRA, scopedCDA} {
		id, err := w.recover(sp228Token, false, target)
		require.NoError(t, err)
		protected = append(protected, id)
	}
	w.refused("a full token", errGovernedActionRecord, func() error { _, err := w.ordinaryProposal(sp228Token); return err })
	w.refused("a full token", errGovernedActionRecord, func() error { _, err := w.recover(sp228Token, false, scopedFCA); return err })
	require.Equal(t, before, qualRegistryValue(t, w.store, otherKey), "the other token's aggregate is untouched")
	w.expect(sp228Other, nil, nil)

	// The other programme's recovery of the same role on its own token, with
	// certificates the first programme's roles signed in their own scope:
	// the token's programme is a native fact, and they are not its roles.
	theirs := w.proposal(sp228Recovery, sp228Other, sp228RecoveryPayload(scopedIRA))
	w.claim(theirs, false, scopedIRA)
	w.signAs = w.scope
	foreign := w.admission(theirs, scopedPR, scopedPA)
	w.signAs = nil
	w.refused("another programme's evidence", errInvalidAuthoritySignatures, func() error { _, err := w.submit(theirs, foreign); return err })
	// A token whose programme the node does not know, or cannot read, has no
	// recovery.
	own := w.admission(theirs, scopedPR, scopedPA)
	delete(w.programme, sp228Other)
	w.refused("a token of no known programme", errGovernedActionRecord, func() error { _, err := w.submit(theirs, own); return err })
	w.programme[sp228Other] = []byte("another programme")
	w.scopeErr = errors.New("the association cannot be read")
	w.refused("an unreadable programme association", w.scopeErr, func() error { _, err := w.submit(theirs, own); return err })
	w.scopeErr = nil

	other, err := w.ordinaryProposal(sp228Other)
	require.NoError(t, err)
	recovered, err := w.recover(sp228Other, false, scopedIRA)
	require.NoError(t, err, "the same target role, another programme and token")
	w.expect(sp228Other, [][]byte{other}, [][]byte{recovered})
	w.expect(sp228Token, ordinary, protected)
}

// Case 6: restart (A1565). The records are rebuilt on the committed store.
// Members, categories, capacities, the flat shape and pending work are what
// they were; nothing is counted in memory.
func TestQualSP228HRestartKeepsOccupancyAndAdmission(t *testing.T) {
	w := sp228WorldNew(t, 4, 2, 2)
	ordinary, err := w.ordinaryProposal(sp228Token)
	require.NoError(t, err)
	recovery, err := w.recover(sp228Token, false, scopedIRA)
	require.NoError(t, err)
	restart := func() {
		_, _, commitErr := w.boundary.Commit()
		require.NoError(t, commitErr)
		w.store = qualSP224Reopen(t, w.store)
		w.open()
	}
	restart()
	w.expect(sp228Token, [][]byte{ordinary}, [][]byte{recovery})
	w.refused("the same target after restart", errGovernedActionRecord, func() error { _, e := w.recover(sp228Token, false, scopedIRA); return e })
	second, err := w.recover(sp228Token, false, scopedCDA)
	require.NoError(t, err)
	w.refused("a third protected proposal after restart", errGovernedActionRecord, func() error { _, e := w.recover(sp228Token, false, scopedFCA); return e })
	restart()
	w.expect(sp228Token, [][]byte{ordinary}, [][]byte{recovery, second})
	w.at(105)
	require.NoError(t, w.g.authorize(w.ctx, recovery, w.execution(recovery, scopedPR, scopedPA, scopedSA)))
	restart()
	r, _, _, err := w.g.load(recovery)
	require.NoError(t, err)
	require.Equal(t, "EXECUTABLE", r.status)
	require.True(t, r.protected)
	w.at(120)
	require.NoError(t, w.expire(ordinary))
	require.NoError(t, w.expire(recovery))
	restart()
	w.expect(sp228Token, nil, [][]byte{second})
}

// Cases 7 and 8: removal/start races and exact occupancy updates (A1565).
// Start needs a header time before the action's end; expiry needs the end or
// later. At one header time exactly one of them can happen, in either order,
// also when both are asked at once. A started action stays a member; an
// expired one is removed in the same step.
func TestQualSP228HStartAndRemovalNeverBothHappen(t *testing.T) {
	const startCertificate = "class owner start"
	for _, tc := range []struct {
		name          string
		time          uint64
		startFirst    bool
		started, left bool
	}{
		{"before the end, start then expiry", 119, true, true, false},
		{"before the end, expiry then start", 119, false, true, false},
		{"at the end, start then expiry", 120, true, false, true},
		{"at the end, expiry then start", 120, false, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := sp228WorldNew(t, 4, 2, 2)
			id, err := w.recover(sp228Token, false, scopedIRA)
			require.NoError(t, err)
			w.at(105)
			require.NoError(t, w.g.authorize(w.ctx, id, w.execution(id, scopedPR, scopedPA, scopedSA)))
			w.expect(sp228Token, nil, [][]byte{id})
			w.at(tc.time)
			start := func() error { return w.g.start(w.ctx, id, []byte(startCertificate)) }
			expire := func() error { return w.expire(id) }
			first, second := expire, start
			if tc.startFirst {
				first, second = start, expire
			}
			results := []error{first(), second()}
			if !tc.startFirst {
				results[0], results[1] = results[1], results[0]
			}
			require.Equal(t, tc.started, results[0] == nil, "start: %v", results[0])
			require.Equal(t, tc.left, results[1] == nil, "expiry: %v", results[1])
			r, _, _, err := w.g.load(id)
			require.NoError(t, err)
			if tc.started {
				require.Equal(t, "IN_PROGRESS", r.status)
				require.Equal(t, 1, w.owner.effects)
				w.expect(sp228Token, nil, [][]byte{id})
				w.at(999)
				w.refused("a started action is never removed by expiry", errGovernedActionRecord, func() error { return w.expire(id) })
			} else {
				require.Equal(t, "EXPIRED", r.status)
				require.Zero(t, w.owner.effects)
				w.expect(sp228Token, nil, nil)
			}
		})
	}
	// Both asked at once, at each of the two times, under the race detector.
	for _, time := range []uint64{119, 120} {
		w := sp228WorldNew(t, 4, 2, 2)
		id, err := w.recover(sp228Token, false, scopedIRA)
		require.NoError(t, err)
		w.at(105)
		require.NoError(t, w.g.authorize(w.ctx, id, w.execution(id, scopedPR, scopedPA, scopedSA)))
		w.at(time)
		var group sync.WaitGroup
		var started, expired error
		group.Add(2)
		go func() { defer group.Done(); started = w.g.start(w.ctx, id, []byte(startCertificate)) }()
		go func() {
			defer group.Done()
			expired = w.g.cleanup(w.ctx, id, "EXPIRED", []byte("synthetic-no-irreversible-proof"))
		}()
		group.Wait()
		require.False(t, started == nil && expired == nil, "both happened at %d", time)
		r, _, _, err := w.g.load(id)
		require.NoError(t, err)
		members := w.occupancy(sp228Token)
		switch r.status {
		case "IN_PROGRESS":
			require.Equal(t, uint64(119), time)
			require.NoError(t, started)
			require.Len(t, members.protected, 1)
		case "EXPIRED":
			require.Equal(t, uint64(120), time)
			require.NoError(t, expired)
			require.Empty(t, members.protected)
		case "EXECUTABLE":
			// The one that could happen met the other holding the owner.
			require.Len(t, members.protected, 1)
		default:
			t.Fatalf("status %q", r.status)
		}
	}
}

// Case 8, the whole life of both categories against a model kept here, read
// after every step; and case 10: a live protected entry is a member of the
// one aggregate the retirement, singleton and emptiness checks read. It is
// in no other record, and the aggregate is not empty while it lives.
func TestQualSP228HOccupancyIsExactAfterEveryStep(t *testing.T) {
	w := sp228WorldNew(t, 4, 2, 2)
	w.expect(sp228Token, nil, nil)
	o1, err := w.ordinaryProposal(sp228Token)
	require.NoError(t, err)
	w.expect(sp228Token, [][]byte{o1}, nil)
	p1, err := w.recover(sp228Token, false, scopedIRA)
	require.NoError(t, err)
	w.expect(sp228Token, [][]byte{o1}, [][]byte{p1})
	o2, err := w.ordinaryProposal(sp228Token)
	require.NoError(t, err)
	p2, err := w.recover(sp228Token, false, scopedFCA)
	require.NoError(t, err)
	w.expect(sp228Token, [][]byte{o1, o2}, [][]byte{p1, p2})
	w.refused("total reached, ordinary", errGovernedActionRecord, func() error { _, e := w.ordinaryProposal(sp228Token); return e })
	w.refused("total reached, protected", errGovernedActionRecord, func() error { _, e := w.recover(sp228Token, false, scopedCDA); return e })
	w.at(105)
	require.NoError(t, w.g.authorize(w.ctx, p1, w.execution(p1, scopedPR, scopedPA, scopedSA)))
	require.NoError(t, w.g.authorize(w.ctx, o1, []byte("ordinary class certificates")))
	w.expect(sp228Token, [][]byte{o1, o2}, [][]byte{p1, p2})
	require.NoError(t, w.g.start(w.ctx, p1, []byte("class owner start")))
	require.NoError(t, w.g.start(w.ctx, o1, []byte("class owner start")))
	w.expect(sp228Token, [][]byte{o1, o2}, [][]byte{p1, p2})
	// An unstarted protected entry leaves through the existing stale-binding
	// cleanup of its class owner; admission gave no other way out.
	require.NoError(t, w.g.cleanup(w.ctx, p2, "STALE_BINDING", []byte("class owner's canonical proof")))
	w.expect(sp228Token, [][]byte{o1, o2}, [][]byte{p1})
	w.at(120)
	require.NoError(t, w.expire(o2))
	w.expect(sp228Token, [][]byte{o1}, [][]byte{p1})
	w.refused("started ordinary work is not removed", errGovernedActionRecord, func() error { return w.expire(o1) })
	w.refused("started protected work is not removed", errGovernedActionRecord, func() error { return w.expire(p1) })

	// Only the protected entry live: the token's set is not empty.
	only := sp228WorldNew(t, 4, 2, 2)
	id, err := only.recover(sp228Token, false, scopedIRA)
	require.NoError(t, err)
	got := only.occupancy(sp228Token)
	require.Empty(t, got.ordinary)
	require.Equal(t, []string{string(id)}, got.protected)
}

type sp228PlainHost struct{ sp228ClassOwner }

// The subject vocabulary (decision entry 42, point 42.4): a class has the
// subject kind of the table and no other; a token-affecting class binds its
// token; a root class binds none and enters no token set; a class outside the
// table has no subject. The token field stays an identifier.
func TestQualSP228HSubjectVocabularyIsClosed(t *testing.T) {
	w := sp228WorldNew(t, 4, 2, 2)
	frame := func(kind governedSubjectKind, identity []byte) []byte {
		return qualRecordFrame([]byte{byte(kind)}, identity)
	}
	body := []byte("synthetic-complete-class-body")
	base := w.proposal(sp228Ordinary, sp228Token, body)
	for label, change := range map[string]func(*governedActionProposal){
		"a class outside the table":             func(p *governedActionProposal) { p.class = []byte("unlisted-class") },
		"a programme subject for a token class": func(p *governedActionProposal) { p.subject = frame(governedSubjectProgramme, w.scope) },
		"a root subject for a token class":      func(p *governedActionProposal) { p.subject = frame(governedSubjectRoot, []byte(sp228Token)) },
		"a network subject":                     func(p *governedActionProposal) { p.subject = frame(governedSubjectNetwork, []byte(sp228Token)) },
		"an unknown kind":                       func(p *governedActionProposal) { p.subject = frame(5, []byte(sp228Token)) },
		"kind zero":                             func(p *governedActionProposal) { p.subject = frame(0, []byte(sp228Token)) },
		"a bare subject":                        func(p *governedActionProposal) { p.subject = []byte(sp228Token) },
		"another token as subject":              func(p *governedActionProposal) { p.subject = frame(governedSubjectToken, []byte(sp228Other)) },
		"an empty identity": func(p *governedActionProposal) {
			p.subject = qualRecordFrame([]byte{byte(governedSubjectToken)}, nil)
		},
		"a kind of two bytes":                   func(p *governedActionProposal) { p.subject = qualRecordFrame([]byte{1, 1}, []byte(sp228Token)) },
		"a subject with a third field":          func(p *governedActionProposal) { p.subject = qualRecordFrame([]byte{1}, []byte(sp228Token), []byte{1}) },
		"a subject with trailing bytes":         func(p *governedActionProposal) { p.subject = append(w.subject(sp228Token), 0x10, 0) },
		"a token-affecting class without token": func(p *governedActionProposal) { p.token = nil },
		"a token with a nonce":                  func(p *governedActionProposal) { p.token = append([]byte(sp228Token), 0, 1) },
		"a root class with a token": func(p *governedActionProposal) {
			p.class, p.subject = []byte(sp228Root), frame(governedSubjectRoot, []byte("root"))
		},
	} {
		p := base
		change(&p)
		w.refused(label, errGovernedActionRecord, func() error { _, err := w.g.propose(w.ctx, p); return err })
		w.refused(label+", at initialization", errGovernedActionRecord, func() error { return w.g.initialize(w.ctx, p.subject, p.class, p.token) })
	}

	// A root action: no token, and it is in no token's set.
	root := frame(governedSubjectRoot, []byte("root"))
	require.NoError(t, w.g.initialize(w.ctx, root, []byte(sp228Root), nil))
	id, err := w.g.propose(w.ctx, governedActionProposal{subject: root, class: []byte(sp228Root), payload: body,
		bindings: []byte("b"), earliest: 105, until: 120})
	require.NoError(t, err)
	r, _, _, err := w.g.load(id)
	require.NoError(t, err)
	require.False(t, r.protected)
	w.expect(sp228Token, nil, nil)
	w.expect(sp228Other, nil, nil)

	// A token-subject class: the subject is the action's token and no other.
	plain := &sp228PlainHost{}
	build := func(table map[string]governedClassSubject) (*governedActionRecords, error) {
		return newGovernedActionRecordsWithSubjects(w.store, w.boundary, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096,
			[]byte("n"), 4, 2, 2, plain, qualClockSource(w.clock, w.store), table)
	}
	g, err := build(map[string]governedClassSubject{"token-class": {governedSubjectToken, true}})
	require.NoError(t, err)
	own := frame(governedSubjectToken, []byte(sp228Token))
	require.NoError(t, g.initialize(w.ctx, own, []byte("token-class"), []byte(sp228Token)))
	w.refused("a token subject that is not the action's token", errGovernedActionRecord, func() error {
		return g.initialize(w.ctx, frame(governedSubjectToken, []byte(sp228Other)), []byte("token-class"), []byte(sp228Token))
	})
	w.refused("evidence offered to a host without protected admission", errGovernedActionRecord, func() error {
		_, e := g.proposeAdmitted(w.ctx, governedActionProposal{subject: own, class: []byte("token-class"), token: []byte(sp228Token),
			payload: body, bindings: []byte("b"), earliest: 105, until: 120}, []byte("evidence"))
		return e
	})
	_, err = g.proposeAdmitted(w.ctx, governedActionProposal{subject: own, class: []byte("token-class"), token: []byte(sp228Token),
		payload: body, bindings: []byte("b"), earliest: 105, until: 120}, nil)
	require.NoError(t, err)
	w.refused("evidence over the record bound", errGovernedActionRecord, func() error {
		_, e := w.g.proposeAdmitted(w.ctx, base, make([]byte, 4097))
		return e
	})

	for label, table := range map[string]map[string]governedClassSubject{
		"no table":                          nil,
		"an empty table":                    {},
		"a class without a name":            {"": {governedSubjectProgramme, true}},
		"a token class that affects none":   {"c": {governedSubjectToken, false}},
		"a root class that affects a token": {"c": {governedSubjectRoot, true}},
		"a network class with a token":      {"c": {governedSubjectNetwork, true}},
		"kind zero":                         {"c": {0, false}},
		"an unknown kind":                   {"c": {5, false}},
	} {
		_, err = build(table)
		require.ErrorIs(t, err, errGovernedActionRecord, label)
	}
	_, err = build(map[string]governedClassSubject{"p": {governedSubjectProgramme, false}, "n": {governedSubjectNetwork, false}})
	require.NoError(t, err)
	w.refused("the records' own construction rules still apply", errGovernedActionRecord, func() error {
		_, err := newGovernedActionRecordsWithSubjects(w.store, nil, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096,
			[]byte("n"), 4, 2, 2, plain, qualClockSource(w.clock, w.store), w.subjects())
		return err
	})
}

// The construction for the native owner refuses an incomplete admission
// policy: no class owner, no native reader, no recovery class, a recovery
// class that is not a programme-subject token-affecting class of the table or
// is named twice, no byte share, or a missing limit.
func TestQualSP228HConstructionNeedsTheWholePolicy(t *testing.T) {
	w := sp228WorldNew(t, 4, 2, 2)
	good := protectedAdmissionPolicy{classes: [][]byte{[]byte(sp228Recovery)}, scopes: w, reader: w, limits: w.limits(), retainedBytes: 1 << 20}
	build := func(host governedActionHost, policy protectedAdmissionPolicy, protected uint64) error {
		_, err := newProtectedGovernedActionRecords(w.store, w.boundary, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096,
			[]byte("n"), 4, 4-protected, protected, host, qualClockSource(w.clock, w.store), w.subjects(), policy)
		return err
	}
	require.NoError(t, build(w.owner, good, 2))
	var none *sp228ClassOwner
	w.refused("no class owner", errGovernedActionRecord, func() error { return build(none, good, 2) })
	w.refused("no protected part", errGovernedActionRecord, func() error { return build(w.owner, good, 0) })
	for label, change := range map[string]func(*protectedAdmissionPolicy){
		"no reader":                 func(p *protectedAdmissionPolicy) { p.reader = nil },
		"no recovery class":         func(p *protectedAdmissionPolicy) { p.classes = nil },
		"a class outside the table": func(p *protectedAdmissionPolicy) { p.classes = [][]byte{[]byte("unlisted-class")} },
		"a root class":              func(p *protectedAdmissionPolicy) { p.classes = [][]byte{[]byte(sp228Root)} },
		"no programme association":  func(p *protectedAdmissionPolicy) { p.scopes = nil },
		"a class named twice":       func(p *protectedAdmissionPolicy) { p.classes = [][]byte{[]byte(sp228Recovery), []byte(sp228Recovery)} },
		"no byte share":             func(p *protectedAdmissionPolicy) { p.retainedBytes = 0 },
		"no member limit":           func(p *protectedAdmissionPolicy) { p.limits.members = 0 },
		"no proof limit":            func(p *protectedAdmissionPolicy) { p.limits.proofs = 0 },
		"no byte limit":             func(p *protectedAdmissionPolicy) { p.limits.bytes = 0 },
		"no certificate lifetime":   func(p *protectedAdmissionPolicy) { p.limits.lifetime = 0 },
	} {
		policy := good
		change(&policy)
		require.ErrorIs(t, build(w.owner, policy, 2), errGovernedActionRecord, label)
	}
	// A host that was never bound to records admits and authorizes nothing.
	unbound := &protectedAdmissionHost{inner: w.owner}
	_, _, _, err := unbound.Proposal([]byte("envelope"), 1)
	require.ErrorIs(t, err, errGovernedActionRecord)
	require.ErrorIs(t, unbound.Authorize(nil, nil, []byte("envelope"), nil), errGovernedActionRecord)
	require.False(t, unbound.IsInterfaceNil())
	var out *vmcommon.VMOutput
	_ = out
}

// sp228UnreadableStore is the real account store, except that the read of one
// data key of the system account fails from its n-th read on.
type sp228UnreadableStore struct {
	state.AccountsAdapter
	key   []byte
	after int
	reads int
	err   error
}

func (a *sp228UnreadableStore) GetExistingAccount(address []byte) (vmcommon.AccountHandler, error) {
	found, err := a.AccountsAdapter.GetExistingAccount(address)
	user, ok := found.(state.UserAccountHandler)
	if err != nil || !ok {
		return found, err
	}
	return &sp228UnreadableUser{UserAccountHandler: user, owner: a}, nil
}

type sp228UnreadableUser struct {
	state.UserAccountHandler
	owner *sp228UnreadableStore
}

func (u *sp228UnreadableUser) RetrieveValue(key []byte) ([]byte, uint32, error) {
	if bytes.Equal(key, u.owner.key) {
		u.owner.reads++
		if u.owner.reads > u.owner.after {
			return nil, 0, u.owner.err
		}
	}
	return u.UserAccountHandler.RetrieveValue(key)
}

// The flat shape and the state share are decided from stored state. When the
// token's aggregate or a live protected entry cannot be read at that moment,
// or a live protected entry is not a recovery this owner knows, nothing is
// admitted.
func TestQualSP228HAdmissionNeedsReadableLiveState(t *testing.T) {
	w := sp228WorldNew(t, 6, 2, 4)
	live, err := w.recover(sp228Token, false, scopedIRA)
	require.NoError(t, err)
	aggregate := append([]byte(governedActionPrefix+"active@"), qualRecordFrame([]byte("n"), []byte(sp228Token))...)
	action := append([]byte(governedActionPrefix+"action@"), qualRecordFrame([]byte("n"), live)...)
	unreadable := errors.New("the store cannot be read")
	inner := w.store.AccountsAdapter
	// The records read the aggregate once themselves; the second read is the
	// admission host's. The live entry is read by the admission host only.
	for label, fault := range map[string]*sp228UnreadableStore{
		"the aggregate, at the admission host's read": {AccountsAdapter: inner, key: aggregate, after: 1, err: unreadable},
		"the live protected entry":                    {AccountsAdapter: inner, key: action, err: unreadable},
	} {
		w.store.AccountsAdapter = fault
		p := w.proposal(sp228Recovery, sp228Token, sp228RecoveryPayload(scopedCDA))
		w.claim(p, false, scopedCDA)
		_, err = w.g.proposeAdmitted(w.ctx, p, w.admission(p, scopedPR, scopedPA))
		require.ErrorIs(t, err, unreadable, label)
		w.store.AccountsAdapter = inner
	}
	w.expect(sp228Token, nil, [][]byte{live})

	// The records reopened by an owner whose recovery class is another one:
	// the live protected entry is not a recovery it knows.
	_, _, err = w.boundary.Commit()
	require.NoError(t, err)
	w.open()
	subjects := w.subjects()
	subjects["another-recovery-class"] = governedClassSubject{governedSubjectToken, true}
	g, err := newProtectedGovernedActionRecords(w.store, w.boundary, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096,
		[]byte("n"), w.total, w.ordinary, w.protected, &sp228OtherOwner{}, qualClockSource(w.clock, w.store), subjects,
		protectedAdmissionPolicy{classes: [][]byte{[]byte("another-recovery-class")}, scopes: w, reader: w, limits: w.limits(), retainedBytes: w.share})
	require.NoError(t, err)
	require.NoError(t, g.initialize(w.ctx, w.subject(sp228Token), []byte("another-recovery-class"), []byte(sp228Token)))
	p := w.proposal("another-recovery-class", sp228Token, sp228RecoveryPayload(scopedCDA))
	w.claim(p, false, scopedCDA)
	w.refused("a live protected entry of a class this owner does not know", errGovernedActionRecord, func() error {
		_, e := g.proposeAdmitted(w.ctx, p, w.admission(p, scopedPR, scopedPA))
		return e
	})
	_, err = w.recover(sp228Token, false, scopedCDA)
	require.NoError(t, err, "the owner that knows the class still admits")
}

type sp228OtherOwner struct{ sp228ClassOwner }

func (h *sp228OtherOwner) Proposal(envelope []byte, retained uint64) (HeaderMilliseconds, HeaderMilliseconds, bool, error) {
	return 5, 20, bytes.Contains(envelope, []byte("another-recovery-class")), nil
}

// Malformed certificates and envelopes at the admission host itself, and the
// claim premise: every one is a refusal, and the host's view reader hands on
// exactly the view it was given.
func TestQualSP228HMalformedEvidenceAndPremise(t *testing.T) {
	w := sp228WorldNew(t, 4, 2, 2)
	p := w.proposal(sp228Recovery, sp228Token, sp228RecoveryPayload(scopedIRA))
	_, digest, id := w.identity(p)
	w.claim(p, false, scopedIRA)
	proposal := w.certificate(w.request(scopedProgrammeRecovery, scopedPropose, p, id, digest), scopedPR, "proposal")
	good := w.certificate(w.request(scopedProtectedAdmission, scopedDirect, p, id, digest), scopedPA, "admission")
	f := qualA38Split(good)
	rebuilt := func(change func([][]byte)) []byte {
		fields := make([][]byte, len(f))
		copy(fields, f)
		change(fields)
		return qualRecordFrame(fields...)
	}
	indices, signatures := qualA38Split(f[5]), qualA38Split(f[6])
	for label, admission := range map[string][]byte{
		"no set identifier":             rebuilt(func(x [][]byte) { x[0] = nil }),
		"no set hash":                   rebuilt(func(x [][]byte) { x[1] = nil }),
		"a seven-byte version":          rebuilt(func(x [][]byte) { x[2] = x[2][:7] }),
		"a seven-byte start":            rebuilt(func(x [][]byte) { x[3] = x[3][:7] }),
		"a seven-byte end":              rebuilt(func(x [][]byte) { x[4] = x[4][:7] }),
		"another set version":           rebuilt(func(x [][]byte) { x[2] = sp228U64(2) }),
		"another set hash":              rebuilt(func(x [][]byte) { x[1] = bytes.Repeat([]byte{7}, len(x[1])) }),
		"indices that are no frame":     rebuilt(func(x [][]byte) { x[5] = []byte{0xff, 0xff} }),
		"more indices than members":     rebuilt(func(x [][]byte) { x[5] = qualRecordFrame(append(indices, indices...)...) }),
		"fewer signatures than indices": rebuilt(func(x [][]byte) { x[6] = qualRecordFrame(signatures[:2]...) }),
		"signatures that are no frame":  rebuilt(func(x [][]byte) { x[6] = []byte{0xff, 0xff} }),
		"an index of seven bytes":       rebuilt(func(x [][]byte) { x[5] = qualRecordFrame(indices[0][:7], indices[1], indices[2]) }),
		"an index beyond the roster":    rebuilt(func(x [][]byte) { x[5] = qualRecordFrame(indices[0], indices[1], sp228U64(9)) }),
		"a signature with one bit turned": rebuilt(func(x [][]byte) {
			s := bytes.Clone(signatures[0])
			s[0] ^= 1
			x[6] = qualRecordFrame(s, signatures[1], signatures[2])
		}),
		"six fields": qualRecordFrame(f[:6]...),
	} {
		expected := errGovernedActionRecord // malformed certificate framing
		switch label {
		case "another set version", "another set hash", "an index beyond the roster", "a signature with one bit turned":
			expected = errInvalidAuthoritySignatures
		}
		w.refused(label, expected, func() error { _, err := w.submit(p, qualRecordFrame(proposal, admission)); return err })
	}
	w.otherPremise = true
	w.refused("a claim premise naming another role", errInvalidAuthoritySignatures, func() error { _, err := w.submit(p, qualRecordFrame(proposal, good)); return err })
	w.otherPremise = false

	host := w.g.host.(*protectedAdmissionHost)
	subject := w.subject(sp228Token)
	envelope := func(subject, token, payload []byte) []byte {
		return qualRecordFrame([]byte("n"), subject, []byte(sp228Recovery), token, sp228U64(0), sp228U64(100), sp228U64(105), sp228U64(120), payload, []byte("b"))
	}
	for label, raw := range map[string][]byte{
		"an envelope that is no frame": []byte("envelope"),
		"an envelope of nine fields":   qualRecordFrame(qualA38Split(envelope(subject, []byte(sp228Token), p.payload))[:9]...),
		"a recovery without a subject": envelope(nil, []byte(sp228Token), p.payload),
		"a recovery without a token":   envelope(subject, nil, p.payload),
		"a recovery without admission": envelope(subject, []byte(sp228Token), p.payload),
	} {
		_, _, _, err := host.Proposal(raw, 1)
		require.ErrorIs(t, err, errGovernedActionRecord, label)
		_, _, _, err = host.ProposalAdmitted(nil, digest, raw, 1, qualRecordFrame(proposal, good))
		require.ErrorIs(t, err, errGovernedActionRecord, label+", no identifier")
		if label != "a recovery without admission" {
			require.ErrorIs(t, host.Authorize(id, digest, raw, []byte("certificates")), errGovernedActionRecord, label)
		}
	}
	require.Zero(t, w.owner.proposals, "the class owner was asked nothing")
	require.Zero(t, w.owner.authorizations)

	view := scopedAuthorityView{lostRoles: []string{scopedIRA}, claim: "UNAVAILABLE"}
	reader := &protectedViewReader{view}
	require.False(t, reader.IsInterfaceNil())
	handed, err := reader.ReadScopedAuthority(scopedAuthorityRequest{})
	require.NoError(t, err)
	require.Equal(t, view, handed)

	admitted, err := w.submit(p, qualRecordFrame(proposal, good))
	require.NoError(t, err)
	w.expect(sp228Token, nil, [][]byte{admitted})
}

// The recovery cells of the authority check itself (decision entry 43, D2 to
// D4): the claim is UNAVAILABLE and no other; a retired programme has no
// recovery; start, arm, drive and cancellation of a recovery are not admitted
// here; a lost set without a row has no certificate that verifies; an existing
// action has no second proposal or admission.
func TestQualSP228HRecoveryCellsOfTheAuthorityCheck(t *testing.T) {
	w := sp228WorldNew(t, 4, 2, 2)
	p := w.proposal(sp228Recovery, sp228Token, sp228RecoveryPayload(scopedIRA))
	_, digest, id := w.identity(p)
	w.claim(p, false, scopedIRA)
	check := func(r scopedAuthorityRequest, change func(*scopedAuthorityView), role, kind string) error {
		v, err := w.ReadScopedAuthority(r)
		require.NoError(t, err)
		if change != nil {
			change(&v)
		}
		raw := qualA38Split(w.certificate(r, role, kind))
		proof := scopedAuthorityProof{requirement: scopedAuthorityRequirement{role, kind, scopedCurrent}, id: raw[0], hash: raw[1],
			version: binary.BigEndian.Uint64(raw[2]), notBefore: HeaderMilliseconds(binary.BigEndian.Uint64(raw[3])),
			until: HeaderMilliseconds(binary.BigEndian.Uint64(raw[4])), signatures: qualA38Split(raw[6])}
		for _, index := range qualA38Split(raw[5]) {
			proof.indices = append(proof.indices, binary.BigEndian.Uint64(index))
		}
		return verifyScopedAuthorityAt(w.ctx, w.g.codec, &protectedViewReader{v}, r, []scopedAuthorityProof{proof}, w.limits())
	}
	admit := w.request(scopedProtectedAdmission, scopedDirect, p, id, digest)
	propose := w.request(scopedProgrammeRecovery, scopedPropose, p, id, digest)
	require.NoError(t, check(admit, nil, scopedPA, "admission"))
	require.NoError(t, check(propose, nil, scopedPR, "proposal"))
	for label, change := range map[string]func(*scopedAuthorityView){
		"a COMPROMISED claim":           func(v *scopedAuthorityView) { v.claim, v.syntheticClaim.claim = "COMPROMISED", "COMPROMISED" },
		"no claim":                      func(v *scopedAuthorityView) { v.claim, v.lostRoles, v.syntheticClaim = "", nil, nil },
		"a claim without its premise":   func(v *scopedAuthorityView) { v.syntheticClaim = nil },
		"a premise for another action":  func(v *scopedAuthorityView) { v.syntheticClaim.action = []byte("another action") },
		"a premise with fewer roles":    func(v *scopedAuthorityView) { v.syntheticClaim.lostRoles = nil },
		"another member rule":           func(v *scopedAuthorityView) { v.memberRule = 0 },
		"a retired programme":           func(v *scopedAuthorityView) { v.lrc = "RETIRED" },
		"an action that already exists": func(v *scopedAuthorityView) { v.status = "PROPOSED" },
		"the admission lineage authority lost": func(v *scopedAuthorityView) {
			v.lostRoles, v.syntheticClaim.lostRoles = []string{scopedIPAA}, []string{scopedIPAA}
		},
		"a plane that is not normal": func(v *scopedAuthorityView) { v.plane = "FAIL_SAFE" },
	} {
		require.ErrorIs(t, check(admit, change, scopedPA, "admission"), errInvalidAuthoritySignatures, "admission: "+label)
		require.ErrorIs(t, check(propose, change, scopedPR, "proposal"), errInvalidAuthoritySignatures, "proposal: "+label)
	}
	// The admission role's set is distinct from the target's and from the
	// proposer's: a shared key or a shared set identifier refuses (C02 L37-39).
	share := func(role, with string, identifier bool) func(*scopedAuthorityView) {
		return func(v *scopedAuthorityView) {
			current := make(map[string]scopedAuthoritySet, len(v.current))
			for name, set := range v.current {
				current[name] = set
			}
			set := current[role]
			if identifier {
				set.id = bytes.Clone(current[with].id)
			} else {
				set.members = append([][]byte(nil), set.members...)
				set.members[3] = bytes.Clone(current[with].members[3])
			}
			current[role] = set
			v.current, v.bound = current, current
		}
	}
	for _, identifier := range []bool{false, true} {
		require.ErrorIs(t, check(admit, share(scopedIRA, scopedPA, identifier), scopedPA, "admission"), errInvalidAuthoritySignatures,
			"the target shares with the admission role (identifier=%v)", identifier)
		require.ErrorIs(t, check(admit, share(scopedPR, scopedPA, identifier), scopedPA, "admission"), errInvalidAuthoritySignatures,
			"the proposer shares with the admission role (identifier=%v)", identifier)
		require.ErrorIs(t, check(propose, share(scopedIRA, scopedPR, identifier), scopedPR, "proposal"), errInvalidAuthoritySignatures,
			"the target shares with the proposer (identifier=%v)", identifier)
	}
	require.NoError(t, check(admit, share(scopedCDA, scopedFCA, false), scopedPA, "admission"), "roles outside this row do not matter to it")
	for _, phase := range []scopedAuthorityPhase{scopedStart, scopedArm, scopedDrive, scopedCancel, scopedDirect} {
		r := w.request(scopedProgrammeRecovery, phase, p, id, digest)
		require.ErrorIs(t, check(r, nil, scopedPR, "recovery"), errInvalidAuthoritySignatures, "recovery phase %d", phase)
	}
	for _, phase := range []scopedAuthorityPhase{scopedPropose, scopedAuthorize, scopedStart, scopedCancel} {
		r := w.request(scopedProtectedAdmission, phase, p, id, digest)
		require.ErrorIs(t, check(r, nil, scopedPA, "admission"), errInvalidAuthoritySignatures, "admission phase %d", phase)
	}
	withPurpose := admit
	withPurpose.purpose = "HOLDER_RECOVERY"
	require.ErrorIs(t, check(withPurpose, nil, scopedPA, "admission"), errInvalidAuthoritySignatures, "a purpose of another class")
}

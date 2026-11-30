package processing

import (
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/testscommon/drwaBuilders"
)

// SP2-18 I5, second half (CASE_LIST.md dca0d106..., L6183): "a second
// regulated registration after C" by the same issuer - "each per the
// registration's own rules; A's and C's state unaffected either way". On the
// factory-built registering world, with Lane H's sibling (another,
// qual_sp238_h_registering_another_test.go, 59767b4d78): its own bootstrap
// intent and admission decision for the same issuer. The case fixes no
// admit-or-refuse outcome, so both are accepted and checked for their own
// consistency; which one happened is logged and pinned as MEASURED.
func TestQualSP218SASecondRegulatedRegistrationLeavesTheOrdinaryTokensAlone(t *testing.T) {
	r := qualSP238RegisteringNew(t, core.FungibleESDT)
	_, err, seen := r.send(1000, qualSP218SIssue("OrdinaryA", "ORDA"))
	require.NoError(t, err)
	a := qualSP218SIssued(t, seen, "ORDA")
	b := qualSP218SRegister(t, r)
	_, err, seen = r.send(1000, qualSP218SIssue("OrdinaryC", "ORDC"))
	require.NoError(t, err)
	c := qualSP218SIssued(t, seen, "ORDC")
	before := map[string][]byte{a: qualSP218SNativeRecord(t, r, a), c: qualSP218SNativeRecord(t, r, c), b: qualSP218SNativeRecord(t, r, b)}
	bMember := r.value("DRWA@registry@member@" + b)
	require.NotEmpty(t, bMember, "B is a member")
	require.Equal(t, drwaBuilders.U64(1), r.value("DRWA@registry@count"))

	// D: the same issuer's second regulated registration, after C.
	s := r.another(t, "nonce-2", "SecondName", "SECOND")
	_, err, seen = s.send(0, s.intentCall())
	require.NoError(t, err)
	require.False(t, qualSP218SRefused(seen), "the second intent is accepted: %q", seen)
	last, err, seen := s.send(1000, s.registrationCall())
	require.NoError(t, err)
	d := ""
	for _, line := range seen {
		if strings.HasPrefix(line, "upgradeProperties|") {
			d = strings.Split(line, "|")[1]
		}
	}
	admitted := !qualSP218SRefused(seen) && d != ""
	t.Logf("SP2-18_I5B second registration: last=%d admitted=%v token=%q count=%x", last, admitted, d, s.value("DRWA@registry@count"))
	if admitted {
		// Per its own rules: one more member, D regulated, its intent consumed.
		require.True(t, strings.HasPrefix(d, "SECOND-"), d)
		require.Equal(t, drwaBuilders.U64(2), s.value("DRWA@registry@count"))
		require.NotEmpty(t, s.value("DRWA@registry@member@"+d))
		regulated, err := r.w.node.owner.ClassifyToken([]byte(d))
		require.NoError(t, err)
		require.True(t, regulated, "D is regulated")
	} else {
		require.Equal(t, drwaBuilders.U64(1), s.value("DRWA@registry@count"), "a refused registration adds no member")
		require.Empty(t, d, "no token created")
	}
	// MEASURED on this world (Lane H's run sib_1 and this one): admitted.
	require.True(t, admitted, "measured: the product admits the second registration")

	// A's and C's state unaffected either way; B unchanged.
	for id, record := range before {
		require.Equal(t, record, qualSP218SNativeRecord(t, r, id), id)
	}
	for _, id := range []string{a, c} {
		regulated, err := r.w.node.owner.ClassifyToken([]byte(id))
		require.NoError(t, err)
		require.False(t, regulated, id)
		require.Empty(t, r.value("DRWA@registry@member@"+id), id)
	}
	require.Equal(t, bMember, r.value("DRWA@registry@member@"+b), "B's membership unchanged")
}

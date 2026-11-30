package processing

import (
	"bytes"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/drwaBuilders"
)

// another returns a SIBLING of the registering world (Lane E's
// qualSP238Registering, qual_sp238_factory_registration_test.go, not edited):
// the same node and lease world, issuer, key, shard, authority sets, scope
// owner and domain, with its OWN bootstrap intent (the given nonce and
// name/ticker commitments, its creation body, digest and intent identifier)
// and its OWN admission decision, planted as r's is - under version
// "decision-2" of the same admission head - and named in its planted list.
// Test helper only, for Lane S's SP2-18 case I5 (a second regulated
// registration by the same issuer).
//
// Two limits, stated:
//   - the issuer's transaction nonce: the sibling CONTINUES from r's nonce at
//     the time of this call (both send through w.originalWithValue with their
//     own counter); after the sibling has sent, r must not send again unless
//     its nonce is set to the sibling's;
//   - the decision is planted into the node's store in the block already in
//     execution, WITHOUT a commit (r's own plants were committed before its
//     block began): it is a write of the test outside any transaction, so it
//     stays if a later transaction of the block is reverted.
func (r *qualSP238Registering) another(t *testing.T, nonce, name, ticker string) *qualSP238Registering {
	t.Helper()
	s := *r
	s.t = t
	s.planted = append([]string(nil), r.planted...)
	scope := drwaBuilders.Scope(r.domain, r.owner, qualSP238Programme)
	_, _, admissionVersion, _ := drwaBuilders.PurposeHead(r.hash, r.domain, scope, "REGISTER_TOKEN_ADMISSION", nil, r.sets[0].Body)
	decisionID, decision := drwaBuilders.Decision(r.hash, r.domain, scope, r.issuer, []byte("decision-2"), []byte("off-chain-evidence-commitment-2"),
		admissionVersion, 5000000)
	key := "DRWA@scopedAdmission@decision@" + string(decisionID)
	account, err := r.w.node.user.LoadAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	system := account.(state.UserAccountHandler)
	existing, _, err := system.RetrieveValue([]byte(core.ProtectedKeyPrefix + key))
	require.NoError(t, err)
	require.Empty(t, existing, "the sibling's decision is its own, not r's")
	require.NoError(t, system.SaveKeyValue([]byte(core.ProtectedKeyPrefix+key), decision))
	require.NoError(t, r.w.node.user.SaveAccount(system))
	s.planted = append(s.planted, "the sibling's admission decision (decision-2) - stands in for scopedAdmissionRecords.admit; no product ingress exists")
	s.decision = decision

	family := r.intent.Family
	decimals := uint32(6)
	s.creation = drwaBuilders.CreationBody(family, r.intent.CreationProfile, []byte(name), []byte(ticker), decimals)
	s.intent = r.intent
	s.intent.Nonce = []byte(nonce)
	s.intent.NameCommitment = r.hash(drwaBuilders.Frame([]byte("DRWA/CREATION_NAME/v1"), []byte(name)))
	s.intent.TickerCommitment = r.hash(drwaBuilders.Frame([]byte("DRWA/CREATION_TICKER/v1"), []byte(ticker)))
	s.intent.Decision = decision
	s.body = s.intent.Body()
	s.digest = drwaBuilders.IntentDigest(r.hash, s.body)
	s.intentID = drwaBuilders.IntentID(r.hash, r.domain, r.issuer, qualSP238Programme, s.intent.Nonce, s.digest)
	return &s
}

// The sibling helper's own guarantees, on the registering world: its intent,
// creation, decision and identifiers are its own (not r's); its decision is
// planted and named; its intent is accepted by the product and stored OPEN,
// next to r's consumed one. What a SECOND registration by the same issuer
// then does is the product's rule and Lane S's case (I5): logged here, not
// asserted.
func TestQualSP238TheRegisteringWorldsSiblingHasItsOwnIntentAndDecision(t *testing.T) {
	r := qualSP238RegisteringNew(t, core.FungibleESDT)
	_, err, _ := r.send(0, r.intentCall())
	require.NoError(t, err)
	last, err, seen := r.send(1000, r.registrationCall())
	require.NoError(t, err)
	require.Equal(t, 0, last)
	for _, line := range seen {
		require.False(t, strings.HasPrefix(line, "signalError|"), "r's registration is accepted: %q", line)
	}
	require.Equal(t, drwaBuilders.U64(1), r.value("DRWA@registry@count"))
	rIntentKey := "DRWA@registration@intent@" + string(r.intentID)
	rIntent := r.value(rIntentKey)
	require.NotEmpty(t, rIntent, "r's intent is stored")

	s := r.another(t, "nonce-2", "SecondName", "SECOND")
	require.Equal(t, r.nonce, s.nonce, "the sibling continues the issuer's nonce")
	require.Len(t, s.planted, len(r.planted)+1)
	require.Contains(t, s.planted[len(s.planted)-1], "decision-2")
	for label, pair := range map[string][2][]byte{"intent id": {r.intentID, s.intentID}, "body": {r.body, s.body}, "digest": {r.digest, s.digest},
		"creation": {r.creation, s.creation}, "decision": {r.decision, s.decision}} {
		require.False(t, bytes.Equal(pair[0], pair[1]), "%s: the sibling's own", label)
	}
	intentKey := "DRWA@registration@intent@" + string(s.intentID)
	require.Empty(t, s.value(intentKey))
	last, err, seen = s.send(0, s.intentCall())
	require.NoError(t, err)
	require.Equal(t, 0, last, "the sibling's intent transaction is processed")
	for _, line := range seen {
		require.False(t, strings.HasPrefix(line, "signalError|"), "the sibling's intent is accepted: %q", line)
	}
	require.Equal(t, drwaBuilders.Frame(s.body, []byte("OPEN"), nil), s.value(intentKey), "the product stored the sibling's OPEN intent")
	require.Equal(t, rIntent, r.value(rIntentKey), "r's consumed intent is unchanged by the sibling's")

	last, err, seen = s.send(1000, s.registrationCall())
	t.Logf("SP2-38_SIBLING second registration by the same issuer: last=%d err=%v count=%x lines=%d", last, err, s.value("DRWA@registry@count"), len(seen))
	for _, line := range seen {
		if strings.HasPrefix(line, "signalError|") {
			t.Logf("SP2-38_SIBLING %s", line)
		}
	}
}

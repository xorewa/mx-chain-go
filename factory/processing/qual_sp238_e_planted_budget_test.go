package processing

import (
	"encoding/binary"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/testscommon/drwaBuilders"
)

// The fixture completion of b6495bb2fb, PINNED (Lane S's pre-check: its two
// mutants - the withdrawal room not counted, nothing counted - survived
// factory/processing whole, since nothing read that budget). The planted
// budget record grows, across qualSP238RegisteringOn, by exactly what the
// product's writers retain for what it plants (owner decisions 115, 128 item
// 1), each record counted as chargeRetainedUsage counts a new one - its key
// and its value - and the decision's withdrawal record's room as
// retainAdmission reserves it - its key and the decision's body:
//   - enrolment (initialPurposeWrites): the two purpose heads' pointer and
//     version record each, 4 records;
//   - the issuer's first admit: the decision record and the standing record,
//     and the reserved room, 3 records.
//
// Every planted value is read BACK FROM THE STATE; the rate fields do not move
// (done in an epoch before the block).
func TestQualSP238ThePlantedBudgetCountsWhatEnrolmentAndTheFirstAdmitRetain(t *testing.T) {
	r := &qualSP238Registering{t: t}
	r.w = qualSP238HLeaseNew(t, qualSP225GenesisStoreBudget(t, 100, 1<<20, 50), func(pcf *processComponentsFactory) {
		pcf.drwaRegistrationIngressInputs.intentGas = 5_000_000
	})
	identity := qualA77Identity(t)
	unit, err := r.w.node.pcf.drwaIdentityOwner.open(filepath.Join(t.TempDir(), "chain-specific"), qualA77IdentityParameters(), identity, qualA77IdentityFresh(identity))
	require.NoError(t, err)
	t.Cleanup(func() { _ = unit.Close() })

	before := r.value("DRWA@scopedAdmission@budget")
	require.Len(t, before, 32, "the genesis budget record")
	qualSP238RegisteringOn(t, r, identity.Domain(), core.FungibleESDT, true)
	after := r.value("DRWA@scopedAdmission@budget")
	require.Len(t, after, 32)

	retained := func(key string) uint64 {
		value := r.value(key)
		require.NotEmpty(t, value, "%s is planted", key)
		return uint64(len(core.ProtectedKeyPrefix+key) + len(value))
	}
	scope := drwaBuilders.Scope(r.domain, r.owner, qualSP238Programme)
	var records, bytes uint64
	var admissionVersion []byte
	for _, i := range []int{0, 2} {
		purpose := map[int]string{0: "REGISTER_TOKEN_ADMISSION", 2: "REGISTER_TOKEN"}[i]
		head, _, version, _ := drwaBuilders.PurposeHead(r.hash, r.domain, scope, purpose, nil, r.sets[i].Body)
		if i == 0 {
			admissionVersion = version
		}
		bytes += retained("DRWA@scopedAdmission@current@"+string(head)) + retained("DRWA@scopedAdmission@version@"+string(version))
		records += 2
	}
	decisionID, decision := drwaBuilders.Decision(r.hash, r.domain, scope, r.issuer, []byte("decision-1"), []byte("off-chain-evidence-commitment"),
		admissionVersion, 5000000)
	require.Equal(t, decision, r.decision)
	standing, _ := drwaBuilders.Standing(r.hash, r.domain, scope, r.issuer)
	bytes += retained("DRWA@scopedAdmission@decision@"+string(decisionID)) + retained("DRWA@scopedAdmission@standing@"+string(standing))
	records += 2
	// The reserved room of the decision's withdrawal record: its key and the
	// decision's body (the record itself is not written).
	require.Empty(t, r.value("DRWA@scopedAdmission@withdrawn@"+string(decisionID)))
	bytes += uint64(len(core.ProtectedKeyPrefix+"DRWA@scopedAdmission@withdrawn@"+string(decisionID)) + len(r.decision))
	records++

	require.Equal(t, uint64(7), records)
	require.Equal(t, binary.BigEndian.Uint64(before)+records, binary.BigEndian.Uint64(after), "the records")
	require.Equal(t, binary.BigEndian.Uint64(before[8:])+bytes, binary.BigEndian.Uint64(after[8:]), "the retained bytes")
	require.Equal(t, before[16:], after[16:], "the rate fields do not move")
}

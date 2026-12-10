package drwa

import (
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Measure the existing finalization interface with a genuinely occupied
// native origin. Only the unrelated SP2-22 fixture class is funded. The D01
// probe always refuses pricing and leaves the registered work untouched.
func TestQualR24D01OccupiedWorksetSYNTHETIC(t *testing.T) {
	source, w, request := qualFresh19D01NativeForProgrammeWithWorkset(t, "synthetic-sp2-03-programme-1", 0, false, true, true)
	w.owner.current = source
	source.canonical = w.current // existing local test-only currentization fixture
	importer := source.finality
	current, _, err := w.gate.verifiedCurrentEpoch(request.Binding.Token, request.Binding.CEBEpoch)
	require.NoError(t, err)
	ceb, err := decodeCEB(w.c, current.body)
	require.NoError(t, err)
	binding, err := source.admission.currentEnrollmentBinding(request.Binding, current, ceb)
	require.NoError(t, err)
	prepare := func() ([]byte, []byte, error) {
		return w.producer.verifiedCurrentizationRecord(w.ctx, binding, request.Evidence)
	}
	qualR24MeasureOccupiedD01Workset(t, w, importer, d01HolderCurrentizationClass, prepare)
}

func TestQualR24D01OccupiedEnrollmentWorksetSYNTHETIC(t *testing.T) {
	require.False(t, d01NativeFinalityConfigured)
	w := qualClaudeR31D01NewWorld(t, "synthetic-sp2-03-programme-1")
	body, cda, fca := w.enrollment(t)
	proof := w.admit(t, body.statement)
	digest, err := w.producer.controlDigest(body.statement, proof)
	require.NoError(t, err)
	pc, pf := qualD01Proof(t, w.cda, digest), qualD01Proof(t, w.fca, digest)
	n := newSP222Node(t, core.MetachainShardId, true)
	n.store = w.store
	args := n.imp.args
	args.Accounts, args.Marshaller, args.Hasher = w.store, w.c.marshaller, w.c.hasher
	args.Activation = func(uint32, uint64) error { return nil } // existing isolated component fixture
	fixture := &sp222Class{gas: n.class.gas}                    // existing synthetic class fixture; the D01 probe refuses all pricing
	args.Classes = map[string]FinalityRecordClass{"class/": n.class, d01HolderEnrollmentClass: fixture}
	n.imp, err = NewFinalityImport(args)
	require.NoError(t, err)
	h := n.next(false)
	require.NoError(t, h.SetTimeStamp(20))
	require.NoError(t, n.begin(h))
	w.clock.End(w.ctx)
	clock, flags := qualHeaderTimeOwnerAndFlags(t)
	flags.IsFlagEnabledInEpochCalled = func(flag core.EnableEpochFlag, _ uint32) bool { return flag == common.SupernovaFlag }
	w.ctx, err = clock.Begin(h)
	require.NoError(t, err)
	w.clock, w.time = clock, qualClockSource(clock, w.store)
	w.producer.time, w.owner.reader.time = w.time, w.time
	t.Cleanup(func() { clock.End(w.ctx); n.imp.EndBlock(false) })
	qualR24MeasureOccupiedD01Workset(t, w, n.imp, d01HolderEnrollmentClass, func() ([]byte, []byte, error) {
		return w.producer.verifiedEnrollmentRecord(w.ctx, cda, fca, proof, pc, pf)
	})
}

func qualR24MeasureOccupiedD01Workset(t *testing.T, w *qualClaudeR31D01World, importer *FinalityImport, class string, prepare func() ([]byte, []byte, error)) {
	t.Helper()
	key, body, err := prepare()
	require.NoError(t, err)
	origin, _ := w.ctx.HeaderIdentity()
	records := importer.records
	encoded, err := records.encode(pendingFinalCandidate{key: key, body: body, origin: origin})
	require.NoError(t, err)
	fixture, ok := importer.args.Classes[class].(*sp222Class)
	require.True(t, ok)
	require.NotNil(t, fixture)
	require.Positive(t, fixture.gas)
	other, ok := importer.args.Classes["class/"].(*sp222Class)
	require.True(t, ok)
	require.NotNil(t, other)
	probe := &qualR24D01FundingProbe{FinalityRecordClass: fixture}
	importer.args.Classes[class] = probe

	for i := 1; i <= 2; i++ {
		t.Run(fmt.Sprintf("registered-%d", i), func(t *testing.T) {
			otherKey := []byte(fmt.Sprintf("class/SYNTHETIC-workset-%d", i))
			require.NoError(t, importer.Stage(otherKey, 0, nil, []byte("existing SP2-22 fixture work"), func(gas uint64) error {
				other.charged += gas
				return nil
			}))
			registered, err := records.originItems(origin)
			require.NoError(t, err)
			require.Len(t, registered, i)
			require.Equal(t, uint64(i)*other.gas, other.charged)
			root, journal := qualSP224State(t, w.store)
			outputs := len(w.boundary.outputs)
			require.ErrorIs(t, w.boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
				out, stageErr := w.producer.stageVerifiedD01Record(op, w.ctx, importer, func(uint64) error {
					t.Error("unpriced D01 item must not charge")
					return ErrFinalityImport
				}, d01NewInitialRecord, prepare)
				require.Nil(t, out)
				return nil, stageErr
			}), ErrFinalityImport)
			after, entries := qualSP224State(t, w.store)
			require.Equal(t, root, after)
			require.Equal(t, journal, entries)
			require.Len(t, w.boundary.outputs, outputs)
			require.Len(t, probe.calls, i)
			require.Equal(t, [2]int{len(encoded), i}, probe.calls[i-1])
			stillRegistered, err := records.originItems(origin)
			require.NoError(t, err)
			require.Equal(t, registered, stillRegistered)
			pendingKey, err := records.key("pending", key)
			require.NoError(t, err)
			pending, err := records.read(pendingKey)
			require.NoError(t, err)
			require.Empty(t, pending)
			final, _, err := records.final(key)
			require.NoError(t, err)
			require.Empty(t, final)
			require.Zero(t, fixture.charged)
			t.Logf("D01 occupied workset: class=%s encoded=%d registered=%d tariff=UNSET", class, len(encoded), i)
		})
	}
}

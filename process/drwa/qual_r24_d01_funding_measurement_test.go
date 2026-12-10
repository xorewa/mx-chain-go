package drwa

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Measurement only: records the actual native argument pair and refuses
// pricing. It never returns a positive tariff, charges funds or admits a
// production class. The embedded SP2-22 test class supplies only Admit.
type qualR24D01FundingProbe struct {
	FinalityRecordClass
	calls [][2]int
}

func (p *qualR24D01FundingProbe) FinalizationGas(encodedLength, registeredItems int) uint64 {
	p.calls = append(p.calls, [2]int{encodedLength, registeredItems})
	return 0
}

func qualR24MeasureD01Workset(t *testing.T, programme, class string, w *qualClaudeR31D01World,
	importer *FinalityImport, prepare func() ([]byte, []byte, error)) {
	t.Helper()
	root, journal := qualSP224State(t, w.store)
	origin, shard := w.ctx.HeaderIdentity()
	require.Equal(t, class, d01ClassForShard(shard))
	key, body, err := prepare()
	require.NoError(t, err)
	r := importer.records
	require.NotNil(t, r)
	encoded, err := r.encode(pendingFinalCandidate{key: key, body: body, origin: origin})
	require.NoError(t, err)
	digest := r.codec.hasher.Compute(string(encoded))
	pendingKey, err := r.key("pending", key)
	require.NoError(t, err)
	finalKey, err := r.key("final", key)
	require.NoError(t, err)
	itemKey, err := r.key("item", origin, key)
	require.NoError(t, err)
	workKey, err := r.key(finalityWorkKind, origin, digest)
	require.NoError(t, err)
	originKey, err := r.key("origin", origin)
	require.NoError(t, err)
	openKey, err := r.key(finalityOpenKind)
	require.NoError(t, err)
	registered, err := r.originItems(origin)
	require.NoError(t, err)
	require.Empty(t, registered)
	manifest, err := r.codec.frame(digest)
	require.NoError(t, err)
	probe := &qualR24D01FundingProbe{FinalityRecordClass: importer.args.Classes[class]}
	require.NotNil(t, probe.FinalityRecordClass)
	importer.args.Classes[class] = probe
	charge := func(uint64) error {
		t.Error("unpriced finalization must not charge")
		return ErrFinalityImport
	}
	outputs := len(w.boundary.outputs)
	require.ErrorIs(t, w.boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		out, stageErr := w.producer.stageVerifiedD01Record(op, w.ctx, importer, charge, d01NewInitialRecord, prepare)
		require.Nil(t, out)
		return nil, stageErr
	}), ErrFinalityImport)
	require.Equal(t, [][2]int{{len(encoded), len(registered)}}, probe.calls)
	after, entries := qualSP224State(t, w.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, entries)
	require.Len(t, w.boundary.outputs, outputs)
	for _, k := range [][]byte{pendingKey, finalKey, itemKey, workKey, originKey, openKey} {
		value, readErr := r.read(k)
		require.NoError(t, readErr)
		require.Empty(t, value)
	}
	// Structural codec domain only: measure the exact native manifest
	// ceiling with distinct labelled synthetic commitments, never write
	// them into a store or represent them as actual registered items.
	items := [][]byte{digest}
	for i := 1; i < importer.maxItems; i++ {
		items = append(items, r.codec.hasher.Compute(fmt.Sprintf("SYNTHETIC D01 manifest shape %d", i)))
	}
	maxManifest, err := r.codec.frame(items...)
	require.NoError(t, err)
	got, err := r.decodeOriginItems(maxManifest)
	require.NoError(t, err)
	require.Equal(t, items, got)
	tooMany := append(items, r.codec.hasher.Compute("SYNTHETIC D01 manifest shape beyond ceiling"))
	_, err = r.codec.frame(tooMany...)
	require.ErrorIs(t, err, errInvalidRegistrationRecord)
	t.Logf("D01_MEASURE programme=%s class=%s shard=%d record_limit=%d body=%d logical_key=%d encoded=%d registered=%d pending_key=%d final_key=%d item_key=%d item_value=%d work_key=%d work_value=%d origin_key=%d singleton_manifest=%d open_key=%d open_value=8 retained_bytes=%d max_items=%d max_manifest=%d tariff=UNSET",
		programme, class, shard, r.codec.maxBytes, len(body), len(key), probe.calls[0][0], probe.calls[0][1],
		len(pendingKey), len(finalKey), len(itemKey), len(digest), len(workKey), len(key),
		len(originKey), len(manifest), len(openKey), len(finalKey)+len(encoded), importer.maxItems, len(maxManifest))
}

func TestQualR24D01FundingWorksetsSYNTHETIC(t *testing.T) {
	require.False(t, d01NativeFinalityConfigured)
	for i := 1; i <= 6; i++ {
		programme := fmt.Sprintf("synthetic-sp2-03-programme-%d", i)
		if programme == syntheticC01Programme {
			t.Run(programme+"/public-only", func(t *testing.T) {
				w := qualClaudeR31D01NewWorld(t, programme)
				raw, err := os.ReadFile("testdata/sp2_38_owner255_c01_public_data.json")
				require.NoError(t, err)
				var public map[string]string
				require.NoError(t, json.Unmarshal(raw, &public))
				cda, err := hex.DecodeString(public["cda"])
				require.NoError(t, err)
				fca, err := hex.DecodeString(public["fca"])
				require.NoError(t, err)
				body, err := w.producer.enrollmentBody(cda, fca)
				require.NoError(t, err)
				require.True(t, matchesD01AssessmentSelection(body))
				root, journal := qualSP224State(t, w.store)
				proof := w.admit(t, body.statement)
				require.NoError(t, w.owner.VerifyD01EnrollmentAssessment(w.ctx, body.statement, proof))
				key, record, err := w.producer.verifiedEnrollmentRecord(w.ctx, cda, fca, proof, nil, nil)
				require.ErrorIs(t, err, errD01Enrollment)
				require.Nil(t, key)
				require.Nil(t, record)
				_, err = w.producer.verifyInitialHolderEnrollment(w.ctx, cda, fca)
				require.ErrorIs(t, err, errD01Enrollment)
				after, entries := qualSP224State(t, w.store)
				require.Equal(t, root, after)
				require.Equal(t, journal, entries)
				t.Logf("D01_PUBLIC programme=%s cda=%d fca=%d statement=%d assessment_fixture=%d possession=UNAVAILABLE workset=UNMEASURED", programme, len(cda), len(fca), len(body.statement), len(proof))
			})
			continue
		}
		t.Run(programme+"/enrollment", func(t *testing.T) {
			w := qualClaudeR31D01NewWorld(t, programme)
			body, cda, fca := w.enrollment(t)
			proof := w.admit(t, body.statement)
			digest, err := w.producer.controlDigest(body.statement, proof)
			require.NoError(t, err)
			pc, pf := qualD01Proof(t, w.cda, digest), qualD01Proof(t, w.fca, digest)
			n := newSP222Node(t, core.MetachainShardId, true)
			n.store = w.store
			args := n.imp.args
			args.Accounts, args.Marshaller, args.Hasher = w.store, w.c.marshaller, w.c.hasher
			args.Activation = func(uint32, uint64) error { return nil } // established isolated component fixture
			n.class.gas = 0
			args.Classes = map[string]FinalityRecordClass{d01HolderEnrollmentClass: n.class}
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
			qualR24MeasureD01Workset(t, programme, d01HolderEnrollmentClass, w, n.imp,
				func() ([]byte, []byte, error) {
					return w.producer.verifiedEnrollmentRecord(w.ctx, cda, fca, proof, pc, pf)
				})
		})
		for shard := uint32(0); shard < 3; shard++ { // existing test coordinator geometry
			t.Run(fmt.Sprintf("%s/currentization/shard-%d", programme, shard), func(t *testing.T) {
				source, w, request := qualFresh19D01NativeForProgramme(t, programme, shard, false, true)
				w.owner.current = source
				source.canonical = w.current // labelled synthetic interface fixture, not canonical evidence
				current, _, err := w.gate.verifiedCurrentEpoch(request.Binding.Token, request.Binding.CEBEpoch)
				require.NoError(t, err)
				ceb, err := decodeCEB(w.c, current.body)
				require.NoError(t, err)
				binding, err := source.admission.currentEnrollmentBinding(request.Binding, current, ceb)
				require.NoError(t, err)
				// No positive tariff is used by this probe.
				fixture, ok := source.finality.args.Classes[d01HolderCurrentizationClass].(*sp222Class)
				require.True(t, ok)
				fixture.gas = 0
				qualR24MeasureD01Workset(t, programme, d01HolderCurrentizationClass, w, source.finality,
					func() ([]byte, []byte, error) {
						return w.producer.verifiedCurrentizationRecord(w.ctx, binding, request.Evidence)
					})
			})
		}
	}
}

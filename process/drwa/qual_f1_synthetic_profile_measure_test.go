package drwa

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/config"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/state"
)

// Q3. A counted path envelope: take the largest read and write counts in
// the positive and refused specimens, then charge every read at 4096 bytes
// and every write at 4096 value bytes + 256 key bytes. This conservatively
// prices byte variation within those measured shapes, not arbitrary future
// operations or unmeasured proof verification CPU.
type f1ProfileWorkBound struct {
	reads, writes int
	gas           uint64
}

var f1ProfileBounds = map[string]f1ProfileWorkBound{
	"intent":          {27, 2, 104173600},
	"installation":    {10, 4, 194936000},
	"withdrawal":      {57, 3, 161289600},
	"cancellation":    {10, 2, 98992000},
	"enrolment":       {51, 5, 255404800},
	"admission":       {52, 3, 159765600},
	"acknowledgement": {131, 1, 87900800},
}

func f1ProfileBound(t *testing.T, label string, work sp237Work, accepted bool) {
	t.Helper()
	bound, ok := f1ProfileBounds[label]
	require.True(t, ok, label)
	require.LessOrEqual(t, work.Reads, bound.reads, label)
	require.LessOrEqual(t, work.Writes, bound.writes, label)
	require.LessOrEqual(t, work.ReadBytes, work.Reads*4096, label)
	require.LessOrEqual(t, work.WrittenBytes, work.Writes*4352, label)
	if !accepted {
		require.Zero(t, work.Writes, label)
	}
	envelope := sp237Work{Reads: bound.reads, ReadBytes: bound.reads * 4096, Writes: bound.writes, WrittenBytes: bound.writes * 4352}
	require.Equal(t, bound.gas, sp238CarrierPriced(envelope), label)
	require.LessOrEqual(t, sp238CarrierPriced(work), bound.gas, label)
	t.Logf("F1_PROFILE %s proposed envelope %+v gas=%d", label, envelope, bound.gas)
}

func f1ProfileBoundMeter(t *testing.T, m *sp237Meter) {
	t.Helper()
	writes := 0
	m.seen = func(key, value []byte) {
		require.LessOrEqual(t, len(value), 4096)
		if m.work.Writes > writes {
			writes = m.work.Writes
			require.LessOrEqual(t, len(key), 256)
		}
	}
}

// The same store meter and upstream-derived conversion as activation. These
// are own-operation estimates, not native transaction gas limits or CPU prices.
func f1ProfileMeasure(t *testing.T, store *qualNativeStore, label string, accepted bool, run func() error) sp237Work {
	t.Helper()
	m, off := sp238Metered(store)
	defer off()
	f1ProfileBoundMeter(t, m)
	work := m.measure(t, func() error {
		err := run()
		if accepted {
			require.NoError(t, err)
		} else {
			require.Error(t, err)
		}
		return nil
	})
	t.Logf("F1_PROFILE %s accepted=%t %+v priced=%d", label, accepted, work, sp238CarrierPriced(work))
	if _, ok := f1ProfileBounds[label]; ok {
		f1ProfileBound(t, label, work, accepted)
	} else {
		f1ProfileBound(t, "acknowledgement", work, accepted)
	}
	return work
}

func f1ProfileOriginal(t *testing.T, store *qualNativeStore, label string, accepted bool, run func() (vmcommon.ReturnCode, error)) sp237Work {
	t.Helper()
	return f1ProfileMeasure(t, store, label, accepted, func() error {
		code, err := run()
		require.NoError(t, err)
		if accepted {
			require.Equal(t, vmcommon.Ok, code)
		} else {
			require.Equal(t, vmcommon.UserError, code)
			return ErrRegistrationIngress
		}
		return nil
	})
}

// Enlarge the existing signed fixture to the retained-record boundary.
func f1ProfileSizeIntent(t *testing.T, r *sp238Registration, size int, field int) {
	t.Helper()
	intent := qualA38Split(r.ctx.intentBody)
	intent[field] = append(bytes.Clone(intent[field]), bytes.Repeat([]byte{'n'}, size-len(sp238LongFrame(intent...)))...)
	for len(sp238LongFrame(intent...)) > size {
		intent[field] = intent[field][:len(intent[field])-1]
	}
	r.ctx.intentBody = sp238LongFrame(intent...)
	require.Len(t, r.ctx.intentBody, size)
	r.ctx.intentHash = qualA38Hash(sp238LongFrame([]byte("DRWA/BOOTSTRAP_INTENT_PAYLOAD/v1"), r.ctx.intentBody))
	r.ctx.intentID = qualA38Hash(sp238LongFrame([]byte("DRWA/BOOTSTRAP_INTENT/v1"), r.ctx.network, r.ctx.issuer, r.ctx.programme, intent[3], r.ctx.intentHash))
}

func TestQualF1SyntheticProfileOwnWork(t *testing.T) {
	for _, accepted := range []bool{true, false} {
		t.Run(map[bool]string{true: "accepted", false: "refused"}[accepted], func(t *testing.T) {
			r := sp238IntentNew(t, 0, func(r *sp238Registration, _ state.AccountsAdapter) {
				size := 4059
				if !accepted {
					size = 4060
				}
				f1ProfileSizeIntent(t, r, size, 3)
				a, p, i := r.intentProofs(950, 1040)
				r.bundle = qualRecordFrame(
					qualA38Envelope(qualA38Split(a)[0], r.keys["REGISTER_TOKEN_ADMISSION"], 0, 1, 2, 3, 4),
					qualA38Envelope(qualA38Split(p)[0], r.keys["PROGRAM_ADMINISTRATION"], 0, 1, 2, 3, 4),
					qualA38Envelope(qualA38Split(i)[0], r.keys["REGISTER_TOKEN"], 0, 1, 2, 3, 4))
			})
			r.install()
			f1ProfileOriginal(t, r.w.store.qualNativeStore, "intent", accepted, r.run)

			installation := sp238InstallationNew(t)
			proofs := [][]byte{installation.proof(0, 0, 1, 2, 3, 4), installation.proof(1, 0, 1, 2, 3, 4)}
			if !accepted {
				proofs[1][len(proofs[1])-1] ^= 1
			}
			f1ProfileMeasure(t, installation.w.store.qualNativeStore, "installation", accepted, func() error {
				_, err := installation.owner.Install(installation.token, proofs, 1500)
				return err
			})

			withdraw := sp238WithdrawalNew(t, 0, func(w *sp238Withdrawal) []byte {
				p := w.signed(w.request(), "withdrawal", 0, 950, 1040, w.keys["REGISTER_TOKEN_ADMISSION"], 0, 1, 2, 3, 4)
				if !accepted {
					p[len(p)-1] ^= 1
				}
				return p
			}, nil)
			withdraw.arm(4000000)
			f1ProfileOriginal(t, withdraw.w.store.qualNativeStore, "withdrawal", accepted, withdraw.run)

			cancel := sp238CancellationNew(t, 0, func(w *sp238Withdrawal) []byte {
				p := w.signed(w.cancellationRequest(), "cancellation", 0, 950, 1040, w.keys["REGISTER_TOKEN_ADMISSION"], 0, 1, 2, 3, 4)
				if !accepted {
					p[len(p)-1] ^= 1
				}
				return p
			}, func(w *sp238Withdrawal, accounts state.AccountsAdapter) {
				f1ProfileSizeIntent(t, w.sp238Registration, 4059, 14)
				open := sp238LongFrame(w.ctx.intentBody, []byte("OPEN"), nil)
				require.Len(t, open, 4070)
				sp238Put(t, accounts, append([]byte(registrationIntentPrefix), w.ctx.intentID...), open)
			})
			cancel.armCancellation(3000000)
			f1ProfileOriginal(t, cancel.w.store.qualNativeStore, "cancellation", accepted, cancel.run)

			enrol := sp238EnrolNew(t, sp238EnrolOptions{call: func(e *sp238Enrol, args [][]byte) [][]byte {
				for idx := 2; idx < 4; idx++ {
					_, keys := qualA38Keys(byte(idx - 2))
					args[idx] = qualA38Envelope(qualA38Split(args[idx])[0], keys, 0, 1, 2, 3, 4)
				}
				if !accepted {
					args[3][len(args[3])-1] ^= 1
				}
				return args
			}})
			enrol.arm(3000000)
			f1ProfileOriginal(t, enrol.w.store.qualNativeStore, "enrolment", accepted, enrol.run)

			admit := sp238AdmissionNew(t, sp238AdmissionOptions{
				version: string(bytes.Repeat([]byte{'v'}, 1024)),
				seed: func(a *sp238Admission, accounts state.AccountsAdapter) {
					a.commitment = bytes.Repeat([]byte{'c'}, 2048)
					key := func(kind string, id []byte) []byte { return append([]byte(scopedAdmissionPrefix+kind+"@"), id...) }
					decisionKey, standingKey := key("decision", a.id_1()), key("standing", qualScopedHash("STANDING", a.scope, a.ctx.issuer))
					decision := qualA38Split(a.ctx.intentBody)[10]
					sp238Put(t, accounts, decisionKey, nil)
					sp238Put(t, accounts, standingKey, nil)
					sp238UncountAdmission(t, accounts, decisionKey, standingKey, key("withdrawn", a.id_1()), decision)
				},
				certificate: func(a *sp238Admission) []byte {
					p := a.signed(a.admissionRequest(), "admission", 0, 950, 1040, a.keys["REGISTER_TOKEN_ADMISSION"], 0, 1, 2, 3, 4)
					if !accepted {
						p[len(p)-1] ^= 1
					}
					return p
				}})
			admit.arm(3000000)
			f1ProfileOriginal(t, admit.w.store.qualNativeStore, "admission", accepted, admit.run)
		})
	}
}

func TestQualF1SyntheticProfileBootstrapAcknowledgementWork(t *testing.T) {
	c := sp238ChainNew(t)
	require.NoError(t, c.records.create(c.tr))
	_, err := c.meta.store.Commit()
	require.NoError(t, err)
	c.ready()
	_, err = c.meta.store.Commit()
	require.NoError(t, err)
	w := sp238BootstrapMeasure(t, c)
	require.Len(t, w.legs, 3)
	_, err = c.meta.store.Commit()
	require.NoError(t, err)
	c.presenter, err = NewPhaseAcknowledgements(ArgsPhaseAcknowledgements{Accounts: c.meta.store, Marshaller: c.origin.args.Phase.codec.marshaller, Hasher: c.meta.hasher, RecordBytes: 4096, Shards: 3, Host: c.meta.host})
	require.NoError(t, err)
	require.NoError(t, c.presenter.SetPhase(ConvergenceFamilyBootstrap, bootstrapReadinessPhase, c.phase, c.origin))
	c.shards[1].settle()
	f1ProfileMeasure(t, c.meta.store, "bootstrap acknowledgement", true, func() error { return c.present(1) })
	_, err = c.meta.store.Commit()
	require.NoError(t, err)
	f1ProfileMeasure(t, c.meta.store, "bootstrap acknowledgement repeat", true, func() error { return c.present(1) })
	f1ProfileMeasure(t, c.meta.store, "bootstrap acknowledgement refusal", false, func() error { return c.acknowledge(1, make([]byte, 32), nil, nil) })
}

func TestQualF1SyntheticProfileLedger(t *testing.T) {
	ledger := sp238LedgerMeasure(t, 23)
	records, size := ledger.total()
	t.Logf("F1_PROFILE ledger through activation records=%d retainedBytes=%d", records, size)
	require.Equal(t, 43, records)
	require.Equal(t, 17586, size)
	// D152: 56 activation material records plus one funding record.
	require.Equal(t, 100, records+56+1)
	// Reserve additional setup phases and one refusal-control intent/decision.
	require.LessOrEqual(t, records+56+1+13+4, 128)
	// The capped activation test fits 65536 retained bytes. Setup and
	// the additional first decision/intent need 3624 + 4*4352 at most
	// on the measured path. Round up to the next power-of-two budget.
	require.LessOrEqual(t, 65536+3624+4*4352, 131072)
	limits := qualStageALimits()
	limits.Members = 5
	limits.Records, limits.RetainedBytes, limits.NewRecordsPerEpoch = 128, 131072, 128
	_, err := DecodeInitialProgrammeEvidence(qualStageARaw(t), "synthetic", "proposal", limits, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b())
	require.NoError(t, err)
}

// Price the independently measured setup phases as well as bootstrap. The
// wrapper is used only by the existing full positive/refused setup tests.
func f1ProfileSetupPresentation(w *sp238SSetupMeta, phase string, s *sp238SSetupShard, key []byte, extra [][]byte) error {
	meter, off := sp238Metered(w.meta.store)
	defer off()
	f1ProfileBoundMeter(w.t, meter)
	err := w.present(phase, s, key, extra)
	w.t.Logf("F1_PROFILE %s accepted=%t %+v priced=%d", phase, err == nil, meter.work, sp238CarrierPriced(meter.work))
	f1ProfileBound(w.t, "acknowledgement", meter.work, err == nil)
	return err
}

func TestQualF1SyntheticProfileCapacityAndClass(t *testing.T) {
	// The narrow synthetic lifecycle need only initialize one token class.
	// The class name and subject are explicit in A4239 and D55.
	classes := []config.DRWAActionClass{{Name: "RETIRE_PROGRAM", SubjectKind: 1, TokenAffecting: true}}
	db, err := sp238ClassGenesis(t, classes)
	require.NoError(t, err)
	got, err := CommittedActionClasses(db, &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096)
	require.NoError(t, err)
	require.Equal(t, classes, got)
	footprint, ok := measureGovernedActionCapacity(2, 1, 1, 32, 4096)
	require.True(t, ok)
	require.Equal(t, qualSP228EncodedLength(t, 1, 1, 32), footprint.totalBytes)
	t.Logf("F1_PROFILE D03 total=2 ordinary=1 protected=1 full aggregate bytes=%d", footprint.totalBytes)
}

func f1ProfileSetupBudget(t *testing.T, w *sp238SSetupMeta) (uint64, uint64) {
	t.Helper()
	raw := qualRegistryValue(t, w.meta.store, scopedAdmissionPrefix+"budget")
	require.Len(t, raw, 32)
	return binary.BigEndian.Uint64(raw), binary.BigEndian.Uint64(raw[8:])
}

func TestQualF1SyntheticProfileCertificateCeiling(t *testing.T) {
	const roundMillis, roundsPerEpoch, lifetime = 4000, 55, 600000
	const ceiling = lifetime - roundMillis
	require.Equal(t, 220000, roundMillis*roundsPerEpoch)
	require.Equal(t, 150, lifetime/roundMillis)
	require.Equal(t, 596000, ceiling)
	c := &registrationApprovalCodec{bounds: registrationApprovalBounds{maxValidity: ceiling}}
	require.True(t, c.bootstrapWindowValid(roundMillis, lifetime, roundMillis, lifetime))
	require.True(t, c.bootstrapWindowValid(roundMillis, lifetime, lifetime, lifetime))
	require.False(t, c.bootstrapWindowValid(roundMillis, lifetime+1, roundMillis, lifetime+1))
	require.False(t, c.bootstrapWindowValid(roundMillis, lifetime, roundMillis, lifetime-1))
}

// The setup phase independently verifies the current CEB's complete material
// set. Measure it also at the D152 activation cap, not just the small setup
// fixture. Only the original authority materials are reused.
func f1ProfileMaximumCEB(t *testing.T, original *sp238CEB) *sp238CEB {
	t.Helper()
	b := *original.body
	b.authorities = append([]cebAuthority(nil), original.body.authorities...)
	b.programID, b.supplyAuthoritySetID = []byte{1}, []byte{1}
	b.manifest.ID, b.manifest.Version = []byte{1}, []byte{1}
	b.dependencies = nil
	byKind := map[string][]byte{}
	materials := func(n int) []byte {
		size := activationMaxMaterialBytes / activationMaxMaterials
		if n < activationMaxMaterialBytes%activationMaxMaterials {
			size++
		}
		raw := bytes.Repeat([]byte{'x'}, size)
		raw[0] = byte(n)
		return raw
	}
	for i := range b.authorities {
		// Avoid mutating the original body's authority bindings.
		r := original.references[i]
		byKind[string(r.Kind)] = original.materials[i]
	}
	byKind[cebManifestKind] = materials(0)
	b.manifest.Hash = sp226Hash(byKind[cebManifestKind])
	for i := 1; i < activationMaxMaterials; i++ {
		kind := []byte{byte(i)}
		material := materials(i)
		byKind[string(kind)] = material
		b.dependencies = append(b.dependencies, LocalDependencyReference{kind, []byte{1}, []byte{1}, sp226Hash(material)})
	}
	sp238SortCEB(&b)
	codec := sp238CEBCodec(t)
	raw, err := encodeCEB(codec, &b)
	require.NoError(t, err)
	require.LessOrEqual(t, len(raw), 3128)
	for len(raw) < 3128 {
		b.manifest.ID = append(b.manifest.ID, 'm')
		next, e := encodeCEB(codec, &b)
		require.NoError(t, e)
		if len(next) > 3128 {
			b.manifest.ID = b.manifest.ID[:len(b.manifest.ID)-1]
			break
		}
		raw = next
	}
	out := &sp238CEB{body: &b, raw: raw, hash: sp226Hash(raw), references: b.references()}
	require.Len(t, out.references, 58)
	require.Len(t, out.raw, 3128)
	aggregate := 0
	for i, r := range out.references {
		material := byKind[string(r.Kind)]
		require.NotEmpty(t, material)
		require.Equal(t, r.Hash, sp226Hash(material))
		out.materials = append(out.materials, material)
		if i >= len(b.authorities) {
			aggregate += len(material)
		}
	}
	require.Equal(t, activationMaxMaterialBytes, aggregate)
	return out
}

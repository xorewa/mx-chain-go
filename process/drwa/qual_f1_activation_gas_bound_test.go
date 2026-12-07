package drwa

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/big"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// f1ActivationMeasurement uses the joined product fixture: the real
// metachain processor and lease, the completed bootstrap readiness on three
// shards, and each destination owner. The second signed original is used so
// the full native transaction ceiling, rather than the fixture's 60M gas,
// is available for measuring the configuration space.
const f1MeasuredOwnGas = uint64(83710350)

var f1MeasuredActivationPrice = CarrierPrice{Source: 102584950, Destination: 125070500, Success: 0, Refund: 0, Completion: 4286600}

type f1ActivationMeasured struct {
	combined, own, source, destination, completion, base, total uint64
	body, dataBytes                                             int
}

func f1ActivationMeasurement(t *testing.T, count, totalBytes int, maximalFrame, shortIDs, priced, underfunded, denied bool) f1ActivationMeasured {
	t.Helper()
	var r *sp238Replicated
	if shortIDs {
		r = f1ReplicatedNew(t, false)
	} else {
		r = sp238ReplicatedNew(t, false)
	}
	e := r.e
	codec := e.args.Phase.codec
	b := *e.ceb.body
	b.dependencies = nil
	// The programme ID is the consumed intent's actual one, not a shorter
	// substitute: its width is part of this normal scoped measurement.
	b.programID, b.supplyAuthoritySetID = bytes.Clone(e.r.ctx.programme), []byte{1}
	b.manifest.ID = []byte{1}
	b.manifest.Version = []byte{1}
	makeMaterial := func(n int) []byte {
		nBytes := totalBytes / count
		if n < totalBytes%count {
			nBytes++
		}
		if maximalFrame {
			// Every 127 bytes beyond the mandatory first byte buys one
			// additional length-prefix byte. Maximise the native base.
			extra := totalBytes - count
			long := min(count, extra/127)
			nBytes = 1
			if n < long {
				nBytes += 127
			}
			// The remaining bytes preserve the maximal number of
			// long fields; distribute them without exceeding one leaf.
			remainder := extra - long*127
			for i := 0; i <= n; i++ {
				initial := 1
				if i < long {
					initial += 127
				}
				add := min(remainder, codec.maxBytes-initial)
				if i == n {
					nBytes += add
				}
				remainder -= add
			}
		}
		a := bytes.Repeat([]byte{0x5a}, nBytes)
		a[0] = byte(n)
		return a
	}
	byKind := map[string][]byte{cebManifestKind: makeMaterial(0)}
	b.manifest.Hash = codec.hasher.Compute(string(byKind[cebManifestKind]))
	for i := 1; i < count; i++ {
		kind := []byte{byte(i)}
		a := makeMaterial(i)
		byKind[string(kind)] = a
		b.dependencies = append(b.dependencies, LocalDependencyReference{kind, []byte{1}, []byte{1}, codec.hasher.Compute(string(a))})
	}
	sp238SortCEB(&b)
	// For a fixed count, put the available body bytes into a reference
	// identity. The body itself still fills the admission frame; the identity
	// also contributes to the retained dependency's key bytes.
	cert := e.certificates(e.ceb.hash)
	bound := sp238SGenesisBound(t, codec, e.token, cert)
	raw, err := encodeCEB(codec, &b)
	require.NoError(t, err)
	if len(raw) > bound {
		t.Fatalf("count=%d body=%d does not fit certificate frame bound %d", count, len(raw), bound)
	}
	for n := bound - len(raw) + 1; n >= 1; n-- {
		b.manifest.ID = bytes.Repeat([]byte{'m'}, n)
		raw, err = encodeCEB(codec, &b)
		if err == nil && len(raw) <= bound {
			break
		}
	}
	require.NoError(t, err)
	hash := codec.hasher.Compute(string(raw))
	materials := make([][]byte, 0, count)
	materials = append(materials, byKind[cebManifestKind])
	for _, d := range b.dependencies {
		materials = append(materials, byKind[string(d.Kind)])
	}
	require.Len(t, materials, count)
	cert = e.certificates(hash)
	data := []byte(vm.DRWAActivationFunction + "@" + hex.EncodeToString(e.token) + "@" + hex.EncodeToString(raw) + "@" + hex.EncodeToString(cert) + "@" + hex.EncodeToString(qualRecordFrame(materials...)))
	limits := qualStageALimits()
	resources := RegistrationResourceLimits{Records: limits.Records, RetainedBytes: limits.RetainedBytes, NewRecordsPerEpoch: limits.NewRecordsPerEpoch}
	e.args.Registration.args.Limits = resources
	e.args.Replication.funding.args.Limits = resources
	e.args.Replication.retention.limits = resources
	e.args.Host.(*BurnBoundConvergenceHost).args.Limits = resources
	r.funding.args.Limits = resources
	// The joined fixture plants some records with the test-only writer, so
	// charge the already-measured product ledger's prior occupancy too.
	ledger := sp238LedgerMeasure(t, 23)
	priorRecords, priorBytes := ledger.total()
	stageRecords, stageBytes := ledger.stage("8 activation")
	priorIntentBytes := 0
	for _, item := range ledger.entries {
		if item.record == "intent OPEN" || item.record == "intent OPEN -> CONSUMED (growth, no record)" || item.record == "association" {
			priorIntentBytes += item.bytes
		}
	}
	actualIntentBytes := 0
	for _, key := range [][]byte{append([]byte(registrationIntentPrefix), e.r.ctx.intentID...), append([]byte(registrationAssociationPrefix), e.token...)} {
		actualIntentBytes += len(key) + len(e.value(key))
	}
	priorBytes += max(0, actualIntentBytes-priorIntentBytes)
	budgetKey := []byte(scopedAdmissionPrefix + "budget")
	budget := bytes.Clone(e.value(budgetKey))
	binary.BigEndian.PutUint64(budget, uint64(priorRecords-stageRecords))
	binary.BigEndian.PutUint64(budget[8:], uint64(priorBytes-stageBytes))
	e.put(e.r.w.store, budgetKey, budget)
	beforeCount, beforeBytes := e.r.budget()
	w := e.r.w
	gasLimit := uint64(sp238MaxGasLimitPerTx)
	if priced {
		prices := &GasScheduleCarrierPricing{}
		prices.GasScheduleChange(map[string]map[string]uint64{CarrierCostSection: {
			"ActivationStateSource":      f1MeasuredActivationPrice.Source,
			"ActivationStateDestination": f1MeasuredActivationPrice.Destination,
			"ActivationStateSuccess":     f1MeasuredActivationPrice.Success,
			"ActivationStateRefund":      f1MeasuredActivationPrice.Refund,
			"ActivationStateCompletion":  f1MeasuredActivationPrice.Completion,
		}})
		e.args.Replication.funding.args.Prices = prices
		e.gas, e.args.Gas = f1MeasuredOwnGas, f1MeasuredOwnGas
		entry, entryErr := NewActivationIngress(e.args)
		require.NoError(t, entryErr)
		w.candidate.operations.run[vm.DRWAActivationFunction] = entry.Operation()
		leg, legErr := carrierLegGas(f1MeasuredActivationPrice)
		require.NoError(t, legErr)
		// The lease fixture uses MinGasLimit=1 and GasPerDataByte=1.
		// Give exactly the same post-intrinsic execution budget as
		// the native package's full charge, not its cheaper fixture base.
		gasLimit = 1 + uint64(len(data)) + f1MeasuredOwnGas + f1MeasuredActivationPrice.Source + 3*leg
		if underfunded {
			gasLimit--
		}
	}
	w.execute = w.another(t, data, big.NewInt(0), gasLimit)
	var refused error
	original := w.candidate.operations.run[vm.DRWAActivationFunction]
	w.candidate.operations.run[vm.DRWAActivationFunction] = func(call LeaseOperationCall) (*vmcommon.VMOutput, error) {
		result, runErr := original(call)
		refused = runErr
		return result, runErr
	}
	meta, off := sp238Metered(w.store.qualNativeStore)
	var code vmcommon.ReturnCode
	var ownGas, sourceGas, previous uint64
	var fundingWrite, activeWrite int
	var writes int
	meta.seen = func(key, value []byte) {
		if meta.work.Writes != writes {
			writes = meta.work.Writes
			if bytes.HasPrefix(key, []byte(carrierFundingPrefix)) && fundingWrite == 0 {
				fundingWrite = writes
			}
			if bytes.Equal(key, append([]byte(registrationActivationPrefix), e.token...)) {
				activeWrite = writes
			}
		}
		now := sp238CarrierPriced(meta.work)
		delta := now - previous
		previous = now
		pcs := make([]uintptr, 64)
		n := runtime.Callers(2, pcs)
		frames := runtime.CallersFrames(pcs[:n])
		for {
			frame, more := frames.Next()
			if strings.Contains(frame.Function, "(*ActivationStateOrigin).") {
				sourceGas += delta
				return
			}
			if !more {
				break
			}
		}
		ownGas += delta
	}
	source := meta.measure(t, func() error { var runErr error; code, runErr = r.runActivation(); return runErr })
	meta.seen = nil
	if denied {
		off()
		require.Equal(t, vmcommon.UserError, code)
		if underfunded {
			require.ErrorIs(t, refused, ErrCarrierUnderfunded)
			require.Equal(t, f1MeasuredActivationPrice.Source+3*(f1MeasuredActivationPrice.Destination+f1MeasuredActivationPrice.Completion)-1, r.available)
		} else {
			require.ErrorIs(t, refused, ErrActivationReplicationGasLimit)
		}
		require.Zero(t, source.Writes, "no retained state written by refusal")
		require.Empty(t, w.results())
		require.Equal(t, budget, e.value(budgetKey))
		require.Empty(t, e.value(append([]byte(currentLocalBodyPrefix), qualRecordFrame(e.token, qualA38U64(1))...)))
		require.Equal(t, "BootstrapDeny", string(qualA38Split(e.value(append([]byte(registrationActivationPrefix), e.token...)))[2]))
		effect, effectErr := e.args.Replication.activationEffect(e.token, hash)
		require.NoError(t, effectErr)
		state, readErr := e.args.Replication.funding.Read(ActivationStateCarrierClass, effect)
		require.NoError(t, readErr)
		require.Nil(t, state)
		return f1ActivationMeasured{}
	}
	require.Equal(t, vmcommon.Ok, code, "activation error: %v", refused)
	require.NoError(t, refused)
	require.Positive(t, fundingWrite, "funding was retained")
	require.Greater(t, activeWrite, fundingWrite, "prepaid before Active")
	if priced {
		require.Zero(t, r.initial.GasRemaining)
		require.Equal(t, f1MeasuredActivationPrice.Source+3*(f1MeasuredActivationPrice.Destination+f1MeasuredActivationPrice.Completion), r.available)
	}
	legs := sp232Transfers(r.initial)
	require.Len(t, legs, 3)
	var maxDestination, maxCompletion uint64
	price := sp232Price()
	if priced {
		price = f1MeasuredActivationPrice
	}
	effect, err := e.args.Replication.activationEffect(e.token, hash)
	require.NoError(t, err)
	funded, err := e.args.Replication.funding.Read(ActivationStateCarrierClass, effect)
	require.NoError(t, err)
	require.NotNil(t, funded)
	require.Equal(t, price, funded.Price)
	require.EqualValues(t, 3, funded.Legs)
	require.EqualValues(t, CarrierOpen, funded.Phase)
	// The retained price must also cover a prepaid redrive of an outstanding leg.
	redrive := meta.measure(t, func() error {
		_, redriveErr := e.args.Replication.Redrive(&vmcommon.VMOutput{}, e.token, 2, materials, gasLimit)
		return redriveErr
	})
	t.Logf("F1_GAS_BOUND redrive=%d", sp238CarrierPriced(redrive))
	if priced {
		require.LessOrEqual(t, sp238CarrierPriced(redrive), price.Source)
	}

	for shard := uint32(0); shard < 3; shard++ {
		s := r.chain.shards[shard]
		meter, unmeter := sp238Metered(s.store)
		_, args := sp238Arguments(t, legs[shard])
		dest := meter.measure(t, func() error {
			input := r.call(shard, args...)
			input.GasProvided = legs[shard].GasLimit
			ans, e2 := r.owners[shard].Function().ProcessBuiltinFunction(nil, nil, input)
			if e2 == nil {
				require.Equal(t, vmcommon.Ok, ans.ReturnCode)
				require.Equal(t, max(price.Success, price.Refund)+price.Completion, ans.GasRemaining)
			}
			return e2
		})
		unmeter()
		maxDestination = max(maxDestination, sp238CarrierPriced(dest))
		completion := meta.measure(t, func() error {
			_, _, result, e2 := r.origin.Outcome(sp238Callback(ActivationStateFunctionName, e.token, shard, max(price.Success, price.Refund)+price.Completion))
			if e2 == nil {
				require.True(t, result.Applied)
				require.Equal(t, max(price.Success, price.Refund), result.Remaining)
			}
			return e2
		})
		maxCompletion = max(maxCompletion, sp238CarrierPriced(completion))
		t.Logf("F1_GAS_LEG shard=%d destination=%d completion=%d", shard, sp238CarrierPriced(dest), sp238CarrierPriced(completion))
		if priced {
			// The corrected fixture's actual programme identity changes
			// retained key bytes, not the original configured reserve.
			require.EqualValues(t, 125004500, sp238CarrierPriced(dest))
			require.LessOrEqual(t, sp238CarrierPriced(dest), price.Destination)
			require.Equal(t, price.Completion, sp238CarrierPriced(completion))
		}
	}
	funded, err = e.args.Replication.funding.Read(ActivationStateCarrierClass, effect)
	require.NoError(t, err)
	require.EqualValues(t, CarrierTerminal, funded.Phase)
	off()
	cfg, err := common.LoadEconomicsConfig(filepath.Join("..", "..", "cmd", "node", "config", "economics.toml"))
	require.NoError(t, err)
	gasPerByte, err := strconv.ParseUint(cfg.FeeSettings.GasPerDataByte, 10, 64)
	require.NoError(t, err)
	last := cfg.FeeSettings.GasLimitSettings[len(cfg.FeeSettings.GasLimitSettings)-1]
	require.Equal(t, "600000000", last.MaxGasLimitPerTx)
	require.Equal(t, "600000000", last.MaxGasLimitPerBlock)
	minGas, err := strconv.ParseUint(last.MinGasLimit, 10, 64)
	require.NoError(t, err)
	guardGas, err := strconv.ParseUint(last.ExtraGasLimitGuardedTx, 10, 64)
	require.NoError(t, err)
	// Include the maximum native base (the guarded original is an allowed
	// caller too), rather than the fixture economics' synthetic base.
	base := minGas + guardGas + gasPerByte*uint64(len(data))
	combined := sp238CarrierPriced(source)
	require.Equal(t, combined, ownGas+sourceGas)
	leg := maxDestination + maxCompletion
	total := base + combined + 3*leg
	t.Logf("F1_GAS_BOUND count=%d bytes=%d body=%d data=%d prior=%d/%d base=%d combined=%d own=%d source=%d destination=%d completion=%d leg=%d total=%d sourceWork=%+v", count, totalBytes, len(raw), len(data), beforeCount, beforeBytes, base, combined, ownGas, sourceGas, maxDestination, maxCompletion, leg, total, source)
	return f1ActivationMeasured{combined: combined, own: ownGas, source: sourceGas, destination: maxDestination, completion: maxCompletion, base: base, total: total, body: len(raw), dataBytes: len(data)}
}

func TestQualF1ActivationGasMeasurementGrid(t *testing.T) {
	saved := sp232Token
	t.Cleanup(func() { sp232Token = saved })
	sp232Token = "REGULATEDX-0a1b2c"
	for _, count := range []int{2, 3, 5, 10, 20, 30, 40, 50} {
		for _, size := range []int{100, 500, 1000} {
			t.Run(fmt.Sprintf("%d_%d", count, size), func(t *testing.T) {
				measured := f1ActivationMeasurement(t, count, count*size, false, false, false, false, count*size > activationMaxMaterialBytes)
				if count*size <= activationMaxMaterialBytes {
					require.LessOrEqual(t, measured.total, uint64(600000000))
					require.LessOrEqual(t, measured.source, f1MeasuredActivationPrice.Source)
					require.LessOrEqual(t, measured.own, f1MeasuredOwnGas)
					require.LessOrEqual(t, measured.destination, f1MeasuredActivationPrice.Destination)
					require.LessOrEqual(t, measured.completion, f1MeasuredActivationPrice.Completion)
				}
			})
		}
	}
}

func TestQualF1ActivationGasAtTheBound(t *testing.T) {
	saved := sp232Token
	t.Cleanup(func() { sp232Token = saved })
	sp232Token = "REGULATEDX-0a1b2c"
	require.Equal(t, 56, activationMaxMaterials)
	require.Equal(t, 58, activationMaxReferences)
	require.Equal(t, 4294, activationMaxMaterialBytes)
	require.Equal(t, 3128, activationMaxGenesisBytes)
	t.Run("exact", func(t *testing.T) {
		m := f1ActivationMeasurement(t, activationMaxMaterials, activationMaxMaterialBytes, true, true, true, false, false)
		// The configured activation price, initial reserves and gas-one-less
		// denial stay unchanged. The original preflight budget owners reuse
		// only exact unchanged native observations, independently recompute
		// each charge, and perform their original native write-time checks.
		// Pin the actual own/source work separately from their reserves.
		require.EqualValues(t, 70896350, m.own)
		require.EqualValues(t, 12814000, f1MeasuredOwnGas-m.own)
		measured := f1MeasuredActivationPrice
		measured.Source -= 11568400
		measured.Destination -= 66000
		require.Equal(t, measured, CarrierPrice{Source: m.source, Destination: m.destination, Completion: m.completion})
		require.EqualValues(t, 91016550, m.source)
		require.EqualValues(t, 575399700, m.total)
		require.EqualValues(t, 11568400, f1MeasuredActivationPrice.Source-m.source)
		require.EqualValues(t, 25613500, m.base)
		require.Equal(t, 3128, m.body)
		require.Equal(t, 17009, m.dataBytes)
		require.LessOrEqual(t, m.destination+m.completion, uint64(600000000))
	})
	t.Run("gas_one_less", func(t *testing.T) {
		f1ActivationMeasurement(t, activationMaxMaterials, activationMaxMaterialBytes, true, true, true, true, true)
	})
	t.Run("material_byte_one_more", func(t *testing.T) {
		f1ActivationMeasurement(t, activationMaxMaterials, activationMaxMaterialBytes+1, true, true, false, false, true)
	})
	t.Run("reference_one_more", func(t *testing.T) {
		f1ActivationMeasurement(t, activationMaxMaterials+1, activationMaxMaterialBytes, true, true, false, false, true)
	})
	t.Run("genesis_one_more", func(t *testing.T) {
		r := f1ReplicatedNew(t, false)
		journal := r.e.r.w.store.JournalLen()
		plan, err := r.e.args.Replication.initialPlan(r.e.token, make([]byte, activationMaxGenesisBytes+1), nil, sp238MaxGasLimitPerTx)
		require.ErrorIs(t, err, ErrActivationReplicationGasLimit)
		require.Nil(t, plan)
		require.Equal(t, journal, r.e.r.w.store.JournalLen())
	})
}

// f1EntryNew varies the certificate set identifiers before the joined world
// is constructed. Rebuild the current heads and the admission decision and
// intent with the same roster and the new identifiers; the real activation
// verifier still verifies the signatures and every binding.
func f1EntryNew(t *testing.T, e *sp238Entry) *sp238Entry {
	t.Helper()
	e.defaults(t)
	base := &sp238Registration{t: t, supported: true, domain: sp238Domain, value: big.NewInt(e.txValue), certificates: &sp238Certificates{}, intentGas: 5000000}
	sp238WorldFrom(t, base, func(r *sp238Registration, accounts state.AccountsAdapter) {
		ctx := r.ctx
		// The package's canonical network domain is the 32-byte hash, not
		// the lease world's shorter placeholder. Rebind the fixture.
		ctx.network = sp238LedgerDomain(t)
		r.domain = string(ctx.network)
		savedDomain := qualFixtureDomain
		qualFixtureDomain = r.domain
		defer func() { qualFixtureDomain = savedDomain }()
		scope := qualRecordFrame(ctx.network, ctx.scopeOwner, ctx.programme)
		ctx.admission.scope, ctx.independent.scope, ctx.pa.scope = scope, scope, scope
		qualLaneTSetID(&ctx.admission, []byte("a"))
		qualLaneTSetID(&ctx.independent, []byte("i"))
		qualLaneTSetID(&ctx.pa, []byte("p"))
		key := func(kind string, id []byte) []byte { return append([]byte(scopedAdmissionPrefix+kind+"@"), id...) }
		for _, item := range []struct {
			set     registrationApprovalAuthority
			purpose string
		}{{ctx.admission, "REGISTER_TOKEN_ADMISSION"}, {ctx.independent, "REGISTER_TOKEN"}} {
			version := qualScopedHash("VERSION", scope, nil, item.set.body)
			sp238Put(t, accounts, key("version", version), qualRecordFrame(scope, nil, item.set.body))
			sp238Put(t, accounts, key("current", qualScopedHash("SCOPE", scope, []byte(item.purpose))), qualRecordFrame(scope, version))
		}
		version := qualScopedHash("VERSION", scope, nil, ctx.admission.body)
		decision := qualRecordFrame(scope, ctx.issuer, []byte("decision-1"), []byte("off-chain-evidence-commitment"), version, qualA38U64(5000))
		sp238Put(t, accounts, key("decision", qualScopedHash("DECISION", scope, ctx.issuer, []byte("decision-1"))), decision)
		fields := qualA38Split(ctx.intentBody)
		fields[0], fields[4], fields[10] = ctx.network, []byte(e.family), decision
		sp238Put(t, accounts, key("standing", qualScopedHash("STANDING", scope, ctx.issuer)), make([]byte, 8))
		ctx.intentBody = qualRecordFrame(fields...)
		qualLaneTRebuildIntent(ctx)
		// Use the largest intent that fits the native association frame:
		// its material-independent reads are part of the measured work.
		fields = qualA38Split(ctx.intentBody)
		for _, index := range []int{9, 14} {
			for len(fields[index]) < 2048 {
				prev := fields[index]
				fields[index] = append(bytes.Clone(prev), 'p')
				candidate := qualRecordFrame(fields...)
				association := qualRecordFrame(e.token, ctx.intentID, ctx.intentHash, candidate, ReservedManagerAddress())
				if len(association) > 4096 {
					fields[index] = prev
					break
				}
			}
		}
		ctx.intentBody = qualRecordFrame(fields...)
		qualLaneTRebuildIntent(ctx)
		e.plant(r, accounts)
	}, func(*sp238Registration) []byte { return e.data })
	e.install()
	return e
}

func f1JoinedOf(t *testing.T, j *sp238Joined) *sp238Joined {
	t.Helper()
	j.roles = &sp233Roles{granted: map[string]bool{}}
	epoch := qualCandidateEpochs(t, qualDRWACandidateFixtures["enableEpochs.toml"].body).EnableEpochs.SupernovaEnableEpoch
	prices := &sp232Prices{price: sp232Price()}
	j.e = f1EntryNew(t, &sp238Entry{token: []byte(sp232Token), family: core.SemiFungibleESDT,
		credit: func(e *sp238Entry, accounts state.AccountsAdapter, tr convergenceTransition) {
			// The full world of SP2-32/33 and the drivers, over this store.
			store := &qualNativeStore{AccountsAdapter: accounts}
			_, err := store.Commit()
			require.NoError(t, err)
			base := newCanonicalTestFixture(t, 0, core.MetachainShardId)
			meta := &sp223World{t: t, store: store, hasher: base.reader.accounts.args.Hasher,
				block: &sp223Block{epoch: epoch, hash: base.bHash, header: base.w.Consumer},
				owner: &sp223Owner{admitted: map[string]struct{}{}}, limits: sp223Ample(), reader: base.reader}
			meta.build()
			w232 := &sp232World{t: t, meta: meta, prices: prices, domain: sp232Domain, limits: sp223Ample()}
			w232.genesisRoot, w232.accounts = meta.root(), meta.store
			w232.build()
			for id := uint32(0); id < 3; id++ {
				w232.shards = append(w232.shards, sp232ShardNew(t, id))
			}
			w233 := &sp233World{sp232World: w232, roles: j.roles, dynamic: true}
			w233.rebuild()
			drivers := &sp238Drivers{sp233World: w233, families: &sp238Families{family: core.SemiFungibleESDT}}
			m := &marshal.GogoProtoMarshalizer{}
			delta, err := NewCarrierFunding(ArgsCarrierFunding{Accounts: drivers.accounts, Marshaller: m, Hasher: meta.hasher, Block: meta.block,
				Prices: &sp238Prices{}, Limits: drivers.limits, RecordBytes: 4096})
			require.NoError(t, err)
			drivers.members, err = NewRegistrationEffectsOwner(ArgsRegistrationEffects{Accounts: drivers.accounts, Marshaller: m, Hasher: meta.hasher,
				Block: meta.block, Funding: delta, Gas: func() uint64 { return 0 }, Shards: 3, Limits: drivers.limits, RecordBytes: 4096})
			require.NoError(t, err)
			drivers.drivers, err = NewRegistrationDrivers(ArgsRegistrationDrivers{Members: drivers.members, Readiness: drivers.readiness,
				Effects: drivers.effects, Families: drivers.families})
			require.NoError(t, err)
			_, err = delta.Accept(RegistryDeltaCarrierClass, registryDeltaEffect(e.token, 0), 3, sp279Total(sp279Delta, 3))
			require.NoError(t, err)
			require.NoError(t, drivers.members.Withhold(drivers.accounts, e.token, 0, nil))
			for _, shard := range drivers.shards {
				shard.binding.held[sp232Context("PREPARED_CEB", 1, nil, nil, nil)] = struct{}{}
			}
			_, err = store.Commit()
			require.NoError(t, err)

			c := sp238ChainOver(t, drivers, registrationApprovalBounds{bytes: 4096, fieldBytes: 2048, roleBytes: 64, familyBytes: 64, maxMembers: 8, maxValidity: 100})
			j.chain = c
			require.Equal(t, e.binding, c.binding, "the phase the entry will complete is the phase this chain credits")
			// Registration created the phase; the shards' native state becomes
			// ready; the bootstrap state is replicated and applied; the
			// presenter credits.
			require.NoError(t, c.records.create(c.tr))
			_, err = store.Commit()
			require.NoError(t, err)
			c.ready()
			_, err = store.Commit()
			require.NoError(t, err)
			c.presenter, err = NewPhaseAcknowledgements(ArgsPhaseAcknowledgements{Accounts: store, Marshaller: m, Hasher: meta.hasher,
				RecordBytes: 4096, Shards: 3, Host: meta.host})
			require.NoError(t, err)
			require.NoError(t, c.presenter.SetPhase(ConvergenceFamilyBootstrap, bootstrapReadinessPhase, c.phase, c.origin))
			if j.byDrivers {
				return
			}
			output := &vmcommon.VMOutput{}
			_, err = c.origin.Replicate(output, c.token, sp279Total(sp238BootstrapPrice, 3))
			require.NoError(t, err)
			_, err = store.Commit()
			require.NoError(t, err)
			_, err = NewPhaseAcknowledgements(ArgsPhaseAcknowledgements{Accounts: store, Marshaller: m, Hasher: meta.hasher,
				RecordBytes: 4096, Shards: 3, Host: meta.host})
			require.NoError(t, err)
			for shard := uint32(0); shard < 3; shard++ {
				s := c.shards[shard]
				if j.oneRecord && shard == 2 {
					codec, codecErr := newRegistrationRecords(s.store, m, meta.hasher, 4096)
					require.NoError(t, codecErr)
					writer, writerErr := NewConvergenceAckWriter(codec, 2)
					require.NoError(t, writerErr)
					require.NoError(t, writer.Acknowledge(c.binding))
				} else {
					require.NoError(t, c.deliver(shard, output.OutputAccounts[string(registryDeltaSystemAddress(shard))].OutputTransfers[0]))
				}
				s.settle()
			}
			for shard := uint32(0); shard < 3; shard++ {
				presentErr := c.present(shard)
				if j.oneRecord && shard == 2 {
					require.Error(t, presentErr, "a shard with only one of the two items is not credited")
					continue
				}
				require.NoError(t, presentErr, "shard %d", shard)
				_, err = store.Commit()
				require.NoError(t, err)
			}
		},
		hostOver: func(e *sp238Entry, phase *BootstrapReadinessOrigin) convergenceHost {
			// The node's owners rebuilt over the lease's own store object, from
			// the state the chain left: the production convergence host with
			// the bootstrap family's owner, and the readiness owner bound into
			// its completion.
			store, m := e.r.w.store, &marshal.GogoProtoMarshalizer{}
			j.phase = phase
			meta := j.chain.meta
			block := &sp223Block{epoch: e.r.w.header.Epoch, hash: meta.block.hash, header: meta.block.header}
			codec, err := newRegistrationRecords(store, m, meta.hasher, 4096)
			require.NoError(t, err)
			host, err := NewConvergenceHost(ArgsConvergenceHost{Accounts: store, Records: codec, Reader: meta.reader, Block: block,
				Limits: sp223Ample(), EvidenceBytes: 1 << 20, Owners: map[string]ConvergenceFamilyOwner{ConvergenceFamilyBootstrap: phase}})
			require.NoError(t, err)
			funding, err := NewCarrierFunding(ArgsCarrierFunding{Accounts: store, Marshaller: m, Hasher: meta.hasher, Block: block, Prices: prices,
				Limits: sp223Ample(), RecordBytes: 4096})
			require.NoError(t, err)
			effects, err := NewAdminEffects(ArgsAdminEffects{Accounts: store, Marshaller: m, Hasher: meta.hasher,
				Domain: func() []byte { return sp232Domain }, Funding: funding, Block: block, Evidence: host, Limits: sp223Ample(), RecordBytes: 4096, Shards: 3})
			require.NoError(t, err)
			readiness, err := NewBurnForAllReadiness(ArgsBurnForAllReadiness{Accounts: store, Marshaller: m, Hasher: meta.hasher,
				Domain: func() []byte { return sp232Domain }, Effects: effects, Funding: funding, Roles: j.roles, Block: block,
				Flags: enableEpochsHandlerMock.NewEnableEpochsHandlerStub(common.DynamicESDTFlag), Limits: sp223Ample(), RecordBytes: 4096, Shards: 3})
			require.NoError(t, err)
			require.NoError(t, readiness.Verify(e.token), "the shards' native state is ready in the lease's store")
			bound, err := NewBurnBoundConvergenceHost(host, readiness)
			require.NoError(t, err)
			return bound
		}})
	return j
}

func f1ReplicatedNew(t *testing.T, activate bool) *sp238Replicated {
	t.Helper()
	r := &sp238Replicated{sp238Joined: f1JoinedOf(t, &sp238Joined{}), t: t}
	m, meta := &marshal.GogoProtoMarshalizer{}, r.chain.meta
	var err error
	r.funding, err = NewCarrierFunding(ArgsCarrierFunding{Accounts: r.e.r.w.store, Marshaller: m, Hasher: meta.hasher,
		Block: &sp223Block{epoch: r.e.r.w.header.Epoch, hash: meta.block.hash, header: meta.block.header}, Prices: &sp238ActivationPrices{},
		Limits: sp223Ample(), RecordBytes: 4096})
	require.NoError(t, err)
	r.origin, err = NewActivationStateOrigin(r.phase, r.funding)
	require.NoError(t, err)
	require.False(t, r.origin.IsInterfaceNil())
	for _, shard := range r.chain.shards {
		owner, ownerErr := NewActivationState(ArgsActivationState{Accounts: shard.store, Marshaller: m, Hasher: meta.hasher, Shard: shard.id,
			Shards: 3, RecordBytes: 4096, Dependencies: r.chain.owners[shard.id].args.Dependencies})
		require.NoError(t, ownerErr)
		require.False(t, owner.IsInterfaceNil())
		r.owners = append(r.owners, owner)
		_, ownerErr = shard.store.Commit()
		require.NoError(t, ownerErr)
	}
	// The materials of the manifest/profile and the other dependencies, in
	// the body's order: the CEB's reference list after its authority sets.
	r.materials = r.e.ceb.materials[len(r.e.ceb.body.authorities):]
	if activate {
		code, err := r.runActivation()
		require.NoError(t, err)
		require.Equal(t, vmcommon.Ok, code)
		require.NotNil(t, r.initial)
		require.Len(t, sp232Transfers(r.initial), 3)
		_, err = r.e.r.w.store.Commit()
		require.NoError(t, err)
	}
	return r
}

func TestQualF1ActivationGasMeasuredEnvelope(t *testing.T) {
	saved := sp232Token
	t.Cleanup(func() { sp232Token = saved })
	sp232Token = "REGULATEDX-0a1b2c"
	for _, n := range []int{2, 10, 30, 54, 56} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			m := f1ActivationMeasurement(t, n, activationMaxMaterialBytes, true, true, false, false, false)
			require.LessOrEqual(t, m.own, f1MeasuredOwnGas)
			require.LessOrEqual(t, m.source, f1MeasuredActivationPrice.Source)
			require.LessOrEqual(t, m.destination, f1MeasuredActivationPrice.Destination)
			require.LessOrEqual(t, m.completion, f1MeasuredActivationPrice.Completion)
			require.LessOrEqual(t, m.total, uint64(600000000))
		})
	}
}

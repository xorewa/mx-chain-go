package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/sharding"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

type sp248ProgrammeFixture struct {
	observation supplyProgrammeObservation
	err         error
	hook        func()
}

func (p *sp248ProgrammeFixture) IsInterfaceNil() bool { return p == nil }
func (p *sp248ProgrammeFixture) ReadSupplyProgramme(_ *HeaderTimeContext, view lifecycleReadView, digest []byte) (supplyProgrammeObservation, error) {
	if p.hook != nil {
		p.hook()
	}
	// Observer buffers are detached from native identity.
	if len(view.token) != 0 {
		view.token[0] ^= 1
	}
	if len(digest) != 0 {
		digest[0] ^= 1
	}
	return p.observation, p.err
}

func sp248Prepare(t *testing.T, w *qualOwnedSupplyWriter, b supplyActionBody, input *vmcommon.ContractCallInput) (*qualF1SupplyPolicy, *sp248ProgrammeFixture, supplyActionCertificate, supplyActionCertificate) {
	t.Helper()
	p, pa, sa := qualF1SupplyPrepare(t, w, b, input)
	// Deliberately different complete direction rows in the synthetic matrix,
	// not an adopted programme default.
	increase := ordinarySupplyFactorTable{required: supplyAllFactors}
	decrease := ordinarySupplyFactorTable{required: supplyAllFactors &^ supplyFactorC3, notApplicable: supplyFactorC3}
	if b.class == supplyOrdinaryDecrease {
		p.p.factors = decrease
		p.p.positive = decrease.required
	}
	f := &sp248ProgrammeFixture{observation: supplyProgrammeObservation{
		scope: bytes.Clone(p.p.scope), digest: bytes.Clone(p.p.digest), class: b.class, retirement: bytes.Clone(b.retirement),
		increase: supplyProgrammeRow{increase, true, true}, decrease: supplyProgrammeRow{decrease, false, true},
		disposal: disposalApplies, redemptionUse: supplyNoOpenRedemption,
	}}
	return p, f, pa, sa
}

func sp248Execute(t *testing.T, w *qualOwnedSupplyWriter, b supplyActionBody, input *vmcommon.ContractCallInput,
	base supplyActionPolicyReader, programme supplyProgrammeReader, pa, sa supplyActionCertificate) error {
	t.Helper()
	r := &routeOperationTestFixture{args: w.args}
	return w.owner.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		native, err := newSupplyNativeOperation(w.args, input.Function)
		if err != nil {
			return nil, err
		}
		output, err := native.executeProgrammeSupply(op, w.reader, w.setup.context, input, b, base, programme, pa, sa, r.resolve)
		if err != nil {
			require.Nil(t, output)
			return nil, err
		}
		require.Equal(t, vmcommon.Ok, output.ReturnCode)
		return []*vmcommon.VMOutput{output}, nil
	})
}

func sp248Refused(t *testing.T, w *qualOwnedSupplyWriter, b supplyActionBody, input *vmcommon.ContractCallInput,
	base supplyActionPolicyReader, programme supplyProgrammeReader, pa, sa supplyActionCertificate) {
	t.Helper()
	root, err := w.db.RootHash()
	require.NoError(t, err)
	root = bytes.Clone(root)
	n, outputs := w.db.JournalLen(), len(w.owner.outputs)
	supply, pos := bytes.Clone(w.host.supply), bytes.Clone(w.host.positions)
	require.Error(t, sp248Execute(t, w, b, input, base, programme, pa, sa))
	w.refresh(t)
	require.Equal(t, supply, w.host.supply)
	require.Equal(t, pos, w.host.positions)
	after, err := w.db.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Equal(t, n, w.db.JournalLen())
	require.Len(t, w.owner.outputs, outputs)
}

func sp248Phase(t *testing.T, w *qualOwnedSupplyWriter, activation, lifecycle string) {
	t.Helper()
	local := &qualNativeStore{AccountsAdapter: w.db}
	qualRecordPut(t, local, append([]byte(registrationActivationPrefix), w.token...), qualLifecycleParent(w.token, w.setup.x.f.owner.id, activation))
	qualRecordPut(t, local, append([]byte(lifecycleRecordPrefix), qualRecordFrame(w.token)...), qualRecordFrame(w.token, certificateNumber(1), []byte(lifecycle)))
}

func TestF2SP248ProgrammeSupplyDisjointClasses(t *testing.T) {
	w := qualOwnedSupplyNew(t, core.Fungible)
	w.begin(t)
	b := qualF1SupplyBody(t, w, supplyOrdinaryIncrease, core.BuiltInFunctionESDTLocalMint, 0, 0, 5)
	in := w.input(b.function, w.origin, w.origin, w.token, []byte{5})
	p, programme, pa, sa := sp248Prepare(t, w, b, in)
	original := programme.observation
	for name, mutate := range map[string]func(*supplyProgrammeObservation){
		"no class":       func(o *supplyProgrammeObservation) { o.class = 0 },
		"terminal label": func(o *supplyProgrammeObservation) { o.class = supplyTerminalDecrease },
		"wrong body":     func(o *supplyProgrammeObservation) { o.digest = bytes.Repeat([]byte{9}, 32) },
		"wrong scope":    func(o *supplyProgrammeObservation) { o.scope = []byte("another scope") },
		"retirement":     func(o *supplyProgrammeObservation) { o.retirement = []byte("retirement") },
		"setup denied":   func(o *supplyProgrammeObservation) { o.increase.setup = false },
		"wrong row":      func(o *supplyProgrammeObservation) { o.increase.factors = o.decrease.factors },
		"partial row": func(o *supplyProgrammeObservation) {
			o.increase.factors = ordinarySupplyFactorTable{required: supplyFactorD1}
		},
		"other direction missing": func(o *supplyProgrammeObservation) { o.decrease.factors = ordinarySupplyFactorTable{} },
	} {
		t.Run(name, func(t *testing.T) {
			programme.observation = original
			mutate(&programme.observation)
			sp248Refused(t, w, b, in, p, programme, pa, sa)
		})
	}
	programme.observation = original
	sp248Refused(t, w, b, in, p, nil, pa, sa)
	sp248Refused(t, w, b, in, nil, programme, pa, sa)
	programme.err = errors.New("programme evidence unavailable")
	sp248Refused(t, w, b, in, p, programme, pa, sa)
	programme.err = nil
	p.err = errors.New("supply evidence unavailable")
	sp248Refused(t, w, b, in, p, programme, pa, sa)
	p.err = nil
	valid := p.p
	p.p.digest = bytes.Repeat([]byte{7}, 32)
	sp248Refused(t, w, b, in, p, programme, pa, sa)
	p.p = valid
	programme.hook = func() {
		qualRecordPut(t, &qualNativeStore{AccountsAdapter: w.db}, []byte("unexpected-policy-mutation"), []byte{1})
	}
	sp248Refused(t, w, b, in, p, programme, pa, sa)
	programme.hook = nil
	for _, flag := range []supplyFactor{supplyFactorB3, supplyFactorC1, supplyFactorC2, supplyFactorC3, supplyFactorC4, supplyFactorD1, supplyFactorE1} {
		p.p = valid
		p.p.positive &^= flag
		sp248Refused(t, w, b, in, p, programme, pa, sa)
	}
	p.p = valid
	sp248Refused(t, w, b, in, p, programme, sa, pa)
	require.NoError(t, sp248Execute(t, w, b, in, p, programme, pa, sa))
	w.refresh(t)
	w.positions(t, 1, 5)
	sp248Refused(t, w, b, in, p, programme, pa, sa)
	b = qualF1SupplyBody(t, w, supplyOrdinaryDecrease, core.BuiltInFunctionESDTLocalBurn, 1, 0, 2)
	in = w.input(b.function, w.origin, w.origin, w.token, []byte{2})
	p, programme, pa, sa = sp248Prepare(t, w, b, in)
	// Declared ordinary-decrease row admits OPEN only. No terminal fallback
	// even with a synthetic current retire-program flag.
	sp248Refused(t, w, b, in, p, programme, pa, sa)
	sp248Phase(t, w, "Active", "OPEN")
	original = programme.observation
	programme.observation.disposal = disposalDoesNotApply
	sp248Refused(t, w, b, in, p, programme, pa, sa)
	programme.observation = original
	valid = p.p
	p.p.disposalObservation = disposalObservedRestricted
	sp248Refused(t, w, b, in, p, programme, pa, sa)
	p.p = valid
	p.p.positive &^= supplyFactorD1
	sp248Refused(t, w, b, in, p, programme, pa, sa)
	p.p = valid
	p.p.fulfilmentBound = false
	sp248Refused(t, w, b, in, p, programme, pa, sa)
	p.p = valid
	programme.observation.redemptionUse = 0
	sp248Refused(t, w, b, in, p, programme, pa, sa)
	programme.observation = original
	require.NoError(t, sp248Execute(t, w, b, in, p, programme, pa, sa))
	w.refresh(t)
	require.Equal(t, uint64(5), w.recordsSupply(t).accounting.cumulativeIssued.Uint64())
	require.Equal(t, uint64(3), w.recordsSupply(t).accounting.liveSupply.Uint64())
	w.positions(t, 2, 3)
	require.NoError(t, w.owner.Abort())
}

func TestF2SP248SignedTerminalPurposeAndRefusals(t *testing.T) {
	w := qualOwnedSupplyNewPlan(t, core.Fungible, false)
	w.setup.h.fields.closurePlan = []byte("burn-and-retire")
	w.begin(t)
	b := qualF1SupplyBody(t, w, supplyOrdinaryIncrease, core.BuiltInFunctionESDTLocalMint, 0, 0, 3)
	in := w.input(b.function, w.origin, w.origin, w.token, []byte{3})
	p, pr, pa, sa := sp248Prepare(t, w, b, in)
	require.NoError(t, sp248Execute(t, w, b, in, p, pr, pa, sa))
	w.refresh(t)
	b = qualF1SupplyBody(t, w, supplyTerminalDecrease, core.BuiltInFunctionESDTLocalBurn, 1, 0, 2)
	in = w.input(b.function, w.origin, w.origin, w.token, []byte{2})
	p, pr, pa, sa = sp248Prepare(t, w, b, in)
	sp248Refused(t, w, b, in, p, pr, pa, sa) // not WIND_DOWN
	sp248Phase(t, w, "WindDownDeny", "WIND_DOWN")
	ordinary := qualF1SupplyBody(t, w, supplyOrdinaryDecrease, b.function, 1, 0, 2)
	op, opr, opa, osa := sp248Prepare(t, w, ordinary, in)
	op.p.positive = 0
	sp248Refused(t, w, ordinary, in, op, opr, opa, osa)
	// No ordinary factor or disposal requirement is borrowed by the fixed
	// terminal row; even an otherwise valid signed request remains terminal.
	p.p.factors, p.p.positive, p.p.disposal = ordinarySupplyFactorTable{}, 0, 0
	pr.observation.increase, pr.observation.decrease = supplyProgrammeRow{}, supplyProgrammeRow{}
	valid := p.p
	for _, mut := range []func(*supplyActionPolicy){
		func(p *supplyActionPolicy) { p.terminalFlag = false },
		func(p *supplyActionPolicy) { p.retireProgramInProgress = false },
		func(p *supplyActionPolicy) { p.retirement = []byte("other action") },
		func(p *supplyActionPolicy) { p.fulfilmentBound = false },
		func(p *supplyActionPolicy) { p.tokenSupplyDecreaseClear = false },
		func(p *supplyActionPolicy) { p.normalPlane = false },
	} {
		p.p = valid
		mut(&p.p)
		sp248Refused(t, w, b, in, p, pr, pa, sa)
	}
	p.p = valid
	pr.observation.class = supplyOrdinaryDecrease
	sp248Refused(t, w, b, in, p, pr, pa, sa)
	pr.observation.class = supplyTerminalDecrease
	sp248Refused(t, w, b, in, p, pr, opa, osa)
	require.NoError(t, sp248Execute(t, w, b, in, p, pr, pa, sa))
	w.refresh(t)
	require.Equal(t, uint64(1), w.recordsSupply(t).accounting.liveSupply.Uint64())
	require.Equal(t, uint64(2), w.recordsSupply(t).accounting.nextSupplyNonce)
	sp248Refused(t, w, b, in, p, pr, pa, sa)
	// Class predicate is independent of origin signature. SP2-49's private
	// carrier still requires signature until its unsigned adapter is proven.
	v := lifecycleReadView{token: b.token, cebHash: b.cebHash, supplyOrigin: b.origin, cebEpoch: b.epoch, tokenType: b.family,
		activation: "WindDownDeny", lifecycle: "WIND_DOWN", closurePlan: []byte("burn-and-retire")}
	p.p.nativeOriginSigned = false
	at, err := w.setup.context.Milliseconds()
	require.NoError(t, err)
	require.NoError(t, validateSupplyProgramme(w.reader.current.current.codec, b, v, p.p, pr.observation, at, 32))
	require.NoError(t, w.owner.Abort())
}

func TestF2SP248ProgrammeSupplyThreeShardLocus(t *testing.T) {
	for offset := uint32(0); offset < 3; offset++ {
		t.Run(string(rune('0'+offset)), func(t *testing.T) {
			var w *qualOwnedSupplyWriter
			if offset == 0 {
				w = qualOwnedSupplyNew(t, core.Fungible)
			} else {
				f, _, h := qualSetupNew(t, uint32(core.Fungible), true, false)
				shard := (f.h.fields.supplyOriginShard + offset) % 3
				coord, err := sharding.NewMultiShardCoordinator(3, shard)
				require.NoError(t, err)
				hook, _ := qualT42Hook(t, f.x.f.store, shard, true)
				_, end := qualT42Install(t, hook, shard, 1)
				t.Cleanup(end)
				f.context, err = hook.EvaluatedHeaderTimeContext()
				require.NoError(t, err)
				f.r, err = newCurrentLifecycleReader(f.r.current, f.x.f.boundary, hook, coord)
				require.NoError(t, err)
				setup, err := newSetupInitialization(f.r, h, 32)
				require.NoError(t, err)
				require.NoError(t, qualSetupExecute(f, setup))
				roots, _, err := f.x.f.boundary.Commit()
				require.NoError(t, err)
				db := qualReopenSupplyAccounts(t, f, roots[0], nil)
				origin := bytes.Clone(f.h.fields.supplyOrigin)
				w = &qualOwnedSupplyWriter{setup: f, db: db, args: routeBuiltinArgs(db, coord, origin), origin: origin, token: []byte("TOKEN-abcdef"), leafVersion: core.NotSpecified}
			}
			w.begin(t)
			b := qualF1SupplyBody(t, w, supplyOrdinaryIncrease, core.BuiltInFunctionESDTLocalMint, 0, 0, 2)
			in := w.input(b.function, w.origin, w.origin, w.token, []byte{2})
			p, pr, pa, sa := sp248Prepare(t, w, b, in)
			if offset == 0 {
				require.NoError(t, sp248Execute(t, w, b, in, p, pr, pa, sa))
				w.refresh(t)
				require.Equal(t, uint64(2), w.recordsSupply(t).accounting.liveSupply.Uint64())
				w.positions(t, 1, 2)
			} else {
				require.Empty(t, w.host.supply)
				sp248Refused(t, w, b, in, p, pr, pa, sa)
				w.positions(t, 0, 0)
				// Wrong execution shard remains a denial for both decrease
				// classes too, even with otherwise exact approval fixtures.
				sp248Phase(t, w, "Active", "OPEN")
				b = qualF1SupplyBody(t, w, supplyOrdinaryDecrease, core.BuiltInFunctionESDTLocalBurn, 0, 0, 1)
				in = w.input(b.function, w.origin, w.origin, w.token, []byte{1})
				p, pr, pa, sa = sp248Prepare(t, w, b, in)
				sp248Refused(t, w, b, in, p, pr, pa, sa)
				w.setup.h.fields.closurePlan = []byte("burn-and-retire")
				sp248Phase(t, w, "WindDownDeny", "WIND_DOWN")
				b = qualF1SupplyBody(t, w, supplyTerminalDecrease, core.BuiltInFunctionESDTLocalBurn, 0, 0, 1)
				p, pr, pa, sa = sp248Prepare(t, w, b, in)
				sp248Refused(t, w, b, in, p, pr, pa, sa)
			}
		})
	}
}

func TestF2SP248OrdinarySupplyPublicDifferential(t *testing.T) {
	// Actual public membership check followed by the untouched native
	// implementation versus no DRWA module. The pre-existing seven-family
	// native-seam differential also runs unchanged in the full suite.
	for _, fn := range []string{core.BuiltInFunctionESDTLocalMint, core.BuiltInFunctionESDTLocalBurn} {
		for _, mode := range []string{"success", "missing role", "insufficient gas"} {
			t.Run(fn+"/"+mode, func(t *testing.T) {
				var initial, final []byte
				var prior *vmcommon.VMOutput
				var priorErr error
				var journal int
				for _, classifying := range []bool{false, true} {
					f, native, _, _ := qualOrdinarySupplyFactory(t, core.Fungible, fn, 7, mode)
					root, err := f.store.RootHash()
					require.NoError(t, err)
					if classifying {
						require.Equal(t, initial, root)
						require.NoError(t, NewBuiltInAdmission(&qualSP225Classifier{}).AdmitBuiltIn(native, f.input))
					} else {
						initial = bytes.Clone(root)
					}
					a, err := f.store.GetExistingAccount(f.source)
					require.NoError(t, err)
					user := a.(vmcommon.UserAccountHandler)
					owner, err := NewRollbackContainment(f.store)
					require.NoError(t, err)
					var output *vmcommon.VMOutput
					err = owner.Execute(func() (*vmcommon.VMOutput, error) {
						var e error
						output, e = native.ProcessBuiltinFunction(user, nil, f.input)
						if e == nil {
							e = f.store.SaveAccount(user)
						}
						return output, e
					})
					root, rootErr := f.store.RootHash()
					require.NoError(t, rootErr)
					if classifying {
						require.Equal(t, priorErr, err)
						require.Equal(t, prior, output)
						require.Equal(t, final, root)
						require.Equal(t, journal, f.store.JournalLen())
					} else {
						priorErr, prior, final, journal = err, output, bytes.Clone(root), f.store.JournalLen()
					}
				}
			})
		}
	}
}

package drwa

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/sharding"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

type qualF1SupplyPolicy struct {
	p   supplyActionPolicy
	err error
}

func (h *qualF1SupplyPolicy) IsInterfaceNil() bool { return h == nil }

func (h *qualF1SupplyPolicy) ReadSupplyAction(_ *HeaderTimeContext, _ lifecycleReadView, _ []byte) (supplyActionPolicy, error) {
	return h.p, h.err
}

func qualF1SupplySet(t *testing.T, label string) (scopedAuthoritySet, []ed25519.PrivateKey) {
	t.Helper()
	s := scopedAuthoritySet{id: []byte(label), hash: bytes.Repeat([]byte(label[:1]), 32), threshold: 3, version: 1}
	var private []ed25519.PrivateKey
	for i := 0; i < 5; i++ {
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		require.NoError(t, err)
		s.members = append(s.members, pub)
		private = append(private, key)
	}
	return s, private
}

func qualF1SupplyProof(t *testing.T, w *qualOwnedSupplyWriter, b supplyActionBody, p supplyActionPolicy, role string,
	set scopedAuthoritySet, keys []ed25519.PrivateKey) supplyActionCertificate {
	t.Helper()
	codec := w.reader.current.current.codec
	body := supplyActionCertificateBody(b, p, role, set)
	at, err := w.setup.context.Milliseconds()
	require.NoError(t, err)
	body.notBefore, body.until = at, at
	raw, err := encodeCertificateBody(codec, body)
	require.NoError(t, err)
	digest, err := certificateDigest(codec, raw)
	require.NoError(t, err)
	proof := supplyActionCertificate{raw: raw, indices: []uint64{0, 1, 2}}
	for _, i := range proof.indices {
		proof.signatures = append(proof.signatures, ed25519.Sign(keys[i], digest))
	}
	return proof
}

func qualF1SupplyBody(t *testing.T, w *qualOwnedSupplyWriter, class supplyAccountingClass, function string, action, nonce, qty uint64) supplyActionBody {
	t.Helper()
	at, err := w.setup.context.Milliseconds()
	require.NoError(t, err)
	b := supplyActionBody{
		validFrom: at, validUntil: at,
		class: class, function: function, actionNonce: action, nonce: nonce, epoch: 1,
		token: w.token, cebHash: w.setup.hash, origin: w.origin, family: w.setup.h.fields.tokenType,
		quantity: new(big.Int).SetUint64(qty), evidence: bytes.Repeat([]byte{0x11}, 32),
	}
	if function == core.BuiltInFunctionESDTNFTCreate {
		b.schema, b.construction = []byte("synthetic-schema"), bytes.Repeat([]byte{0x12}, 32)
		b.previousNonce = nonce - 1
	}
	if class == supplyTerminalDecrease {
		b.retirement = []byte("synthetic-retirement-action")
	}
	return b
}

func qualF1SupplyPrepare(t *testing.T, w *qualOwnedSupplyWriter, b supplyActionBody, in *vmcommon.ContractCallInput) (*qualF1SupplyPolicy, supplyActionCertificate, supplyActionCertificate) {
	t.Helper()
	pa, paKeys := qualF1SupplySet(t, "PA")
	sa, saKeys := qualF1SupplySet(t, "SA")
	digest, err := exactSupplyBody(w.reader.current.current.codec, b, in, 32)
	require.NoError(t, err)
	p := supplyActionPolicy{
		domain: []byte("synthetic-network"), scope: []byte("synthetic-programme"), digest: digest,
		pa: pa, sa: sa, limits: certificateLimits{members: 5, bytes: 4096, lifetime: 100},
		cumulativeCap: big.NewInt(5), leafVersion: &w.leafVersion,
		profileResolved: true, capability: true, nativeOriginSigned: true, normalPlane: true,
		tokenSupplyIncreaseClear: true, tokenSupplyDecreaseClear: true, ownershipClear: true, metadataClear: true,
		ordinaryLifecycleAllowed: true, factors: ordinarySupplyFactorTable{required: supplyAllFactors}, positive: supplyAllFactors,
		disposal: disposalApplies, disposalObservation: disposalObservedClear, fulfilmentBound: true, redemptionRequirementsMet: true,
		terminalFlag: true, retireProgramInProgress: true, retirement: b.retirement,
	}
	return &qualF1SupplyPolicy{p: p}, qualF1SupplyProof(t, w, b, p, scopedPA, pa, paKeys), qualF1SupplyProof(t, w, b, p, scopedSA, sa, saKeys)
}

func qualF1SupplyExecute(t *testing.T, w *qualOwnedSupplyWriter, b supplyActionBody, in *vmcommon.ContractCallInput, policy *qualF1SupplyPolicy, pa, sa supplyActionCertificate) error {
	t.Helper()
	resolve := &routeOperationTestFixture{args: w.args}
	return w.owner.executeOwned(func(owner *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		op, err := newSupplyNativeOperation(w.args, in.Function)
		if err != nil {
			return nil, err
		}
		output, err := op.executeVerifiedSupply(owner, w.reader, w.setup.context, in, b, policy, pa, sa, resolve.resolve)
		if err != nil {
			require.Nil(t, output)
			return nil, err
		}
		require.Equal(t, vmcommon.Ok, output.ReturnCode)
		return []*vmcommon.VMOutput{output}, nil
	})
}

func qualF1SupplyRefused(t *testing.T, w *qualOwnedSupplyWriter, b supplyActionBody, in *vmcommon.ContractCallInput, policy *qualF1SupplyPolicy, pa, sa supplyActionCertificate) {
	t.Helper()
	root, err := w.db.RootHash()
	require.NoError(t, err)
	root = bytes.Clone(root)
	journal, outputs := w.db.JournalLen(), len(w.owner.outputs)
	supply, position := bytes.Clone(w.host.supply), bytes.Clone(w.host.positions)
	require.Error(t, qualF1SupplyExecute(t, w, b, in, policy, pa, sa))
	w.refresh(t)
	require.Equal(t, supply, w.host.supply)
	require.Equal(t, position, w.host.positions)
	after, err := w.db.RootHash()
	require.NoError(t, err)
	require.Equal(t, root, after)
	require.Equal(t, journal, w.db.JournalLen())
	require.Len(t, w.owner.outputs, outputs)
}

func TestQualF1SP249VerifiedAllFamilies(t *testing.T) {
	for _, family := range []core.ESDTType{core.Fungible, core.NonFungibleV2, core.SemiFungible, core.MetaFungible, core.DynamicNFT, core.DynamicSFT, core.DynamicMeta} {
		t.Run(family.String(), func(t *testing.T) {
			w := qualOwnedSupplyNew(t, family)
			w.begin(t)
			mint, burn := core.BuiltInFunctionESDTLocalMint, core.BuiltInFunctionESDTLocalBurn
			nonce, qty := uint64(0), uint64(3)
			args := [][]byte{w.token, {3}}
			if family != core.Fungible {
				mint, burn = core.BuiltInFunctionESDTNFTCreate, core.BuiltInFunctionESDTNFTBurn
				nonce = 1
				if uniqueNonceFamily(family) {
					qty = 1
				}
				args = [][]byte{w.token, {byte(qty)}, []byte("name"), nil, nil, nil, []byte("uri")}
			}
			b := qualF1SupplyBody(t, w, supplyOrdinaryIncrease, mint, 0, nonce, qty)
			in := w.input(mint, w.origin, w.origin, args...)
			p, pa, sa := qualF1SupplyPrepare(t, w, b, in)
			qualF1SupplyRefused(t, w, b, in, p, pa, supplyActionCertificate{})
			// First credit cannot be directed to another holder.
			other := *in
			other.RecipientAddr = bytes.Repeat([]byte{2}, len(w.origin))
			qualF1SupplyRefused(t, w, b, &other, p, pa, sa)
			other = *in
			other.CallerAddr = bytes.Repeat([]byte{2}, len(w.origin))
			qualF1SupplyRefused(t, w, b, &other, p, pa, sa)
			// Both authorities can sign an exact body whose expected effect
			// disagrees with the native parse; it still must not write.
			mismatch := b
			mismatch.quantity = new(big.Int).Add(b.quantity, big.NewInt(1))
			mp, mpa, msa := qualF1SupplyPrepare(t, w, mismatch, in)
			qualF1SupplyRefused(t, w, mismatch, in, mp, mpa, msa)
			require.NoError(t, qualF1SupplyExecute(t, w, b, in, p, pa, sa))
			w.refresh(t)
			require.Equal(t, qty, w.recordsSupply(t).accounting.liveSupply.Uint64())
			w.positions(t, 1, qty)
			qualF1SupplyRefused(t, w, b, in, p, pa, sa)
			action, issued, version := uint64(1), qty, uint64(1)
			if family != core.Fungible && !uniqueNonceFamily(family) {
				add := core.BuiltInFunctionESDTNFTAddQuantity
				b = qualF1SupplyBody(t, w, supplyOrdinaryIncrease, add, action, nonce, 2)
				in = w.input(add, w.origin, w.origin, w.token, []byte{1}, []byte{2})
				p, pa, sa = qualF1SupplyPrepare(t, w, b, in)
				p.p.nonceCap = big.NewInt(4)
				qualF1SupplyRefused(t, w, b, in, p, pa, sa)
				p.p.nonceCap = big.NewInt(5)
				require.NoError(t, qualF1SupplyExecute(t, w, b, in, p, pa, sa))
				w.refresh(t)
				action++
				issued += 2
				version++
				w.positions(t, version, issued)
			}
			args = [][]byte{w.token, {1}}
			if family != core.Fungible {
				args = [][]byte{w.token, {1}, {1}}
			}
			b = qualF1SupplyBody(t, w, supplyOrdinaryDecrease, burn, action, nonce, 1)
			in = w.input(burn, w.origin, w.origin, args...)
			p, pa, sa = qualF1SupplyPrepare(t, w, b, in)
			p.p.positive &^= supplyFactorD1
			qualF1SupplyRefused(t, w, b, in, p, pa, sa)
			p.p.positive = supplyAllFactors
			require.NoError(t, qualF1SupplyExecute(t, w, b, in, p, pa, sa))
			w.refresh(t)
			require.Equal(t, issued, w.recordsSupply(t).accounting.cumulativeIssued.Uint64())
			require.Equal(t, issued-1, w.recordsSupply(t).accounting.liveSupply.Uint64())
			require.Equal(t, action+1, w.recordsSupply(t).accounting.nextSupplyNonce)
			w.positions(t, version+1, issued-1)
			require.NoError(t, w.owner.Abort())
		})
	}
}

func TestQualF1SP249VerifiedRefusalMatrix(t *testing.T) {
	w := qualOwnedSupplyNew(t, core.Fungible)
	w.begin(t)
	b := qualF1SupplyBody(t, w, supplyOrdinaryIncrease, core.BuiltInFunctionESDTLocalMint, 0, 0, 5)
	in := w.input(b.function, w.origin, w.origin, w.token, []byte{5})
	p, pa, sa := qualF1SupplyPrepare(t, w, b, in)
	valid := p.p
	for _, f := range []supplyFactor{supplyFactorB3, supplyFactorC1, supplyFactorC2, supplyFactorC3, supplyFactorC4, supplyFactorD1, supplyFactorE1} {
		p.p = valid
		p.p.positive &^= f
		qualF1SupplyRefused(t, w, b, in, p, pa, sa)
	}
	for _, mutate := range []func(*supplyActionPolicy){
		func(p *supplyActionPolicy) { p.profileResolved = false }, func(p *supplyActionPolicy) { p.capability = false },
		func(p *supplyActionPolicy) { p.tokenSupplyIncreaseClear = false }, func(p *supplyActionPolicy) { p.normalPlane = false },
		func(p *supplyActionPolicy) { p.nativeOriginSigned = false }, func(p *supplyActionPolicy) { p.ownershipClear = false },
		func(p *supplyActionPolicy) { p.ordinaryLifecycleAllowed = false }, func(p *supplyActionPolicy) { p.digest = nil },
		func(p *supplyActionPolicy) { p.sa = p.pa }, func(p *supplyActionPolicy) { p.cumulativeCap = big.NewInt(4) },
	} {
		p.p = valid
		mutate(&p.p)
		qualF1SupplyRefused(t, w, b, in, p, pa, sa)
	}
	p.p = valid
	p.err = errors.New("synthetic read failure")
	qualF1SupplyRefused(t, w, b, in, p, pa, sa)
	p.err = nil
	qualF1SupplyRefused(t, w, b, in, p, sa, pa)
	future := b
	future.validFrom++
	future.validUntil++
	fp, fpa, fsa := qualF1SupplyPrepare(t, w, future, in)
	qualF1SupplyRefused(t, w, future, in, fp, fpa, fsa)
	in.Arguments[1] = []byte{4}
	qualF1SupplyRefused(t, w, b, in, p, pa, sa)
	in.Arguments[1] = []byte{5}
	require.NoError(t, qualF1SupplyExecute(t, w, b, in, p, pa, sa))
	w.refresh(t)
	b = qualF1SupplyBody(t, w, supplyOrdinaryDecrease, core.BuiltInFunctionESDTLocalBurn, 1, 0, 2)
	in = w.input(b.function, w.origin, w.origin, w.token, []byte{2})
	p, pa, sa = qualF1SupplyPrepare(t, w, b, in)
	valid = p.p
	for _, mutate := range []func(*supplyActionPolicy){
		func(p *supplyActionPolicy) { p.tokenSupplyDecreaseClear = false }, func(p *supplyActionPolicy) { p.fulfilmentBound = false },
		func(p *supplyActionPolicy) { p.redemptionRequirementsMet = false }, func(p *supplyActionPolicy) { p.disposalObservation = disposalObservedRestricted },
	} {
		p.p = valid
		mutate(&p.p)
		qualF1SupplyRefused(t, w, b, in, p, pa, sa)
	}
	for _, f := range []supplyFactor{supplyFactorB3, supplyFactorC1, supplyFactorC2, supplyFactorC3, supplyFactorC4, supplyFactorD1, supplyFactorE1} {
		p.p = valid
		p.p.positive &^= f
		qualF1SupplyRefused(t, w, b, in, p, pa, sa)
	}
	p.p = valid
	require.NoError(t, qualF1SupplyExecute(t, w, b, in, p, pa, sa))
	w.refresh(t)
	w.positions(t, 2, 3)
	b = qualF1SupplyBody(t, w, supplyOrdinaryIncrease, core.BuiltInFunctionESDTLocalMint, 2, 0, 1)
	in = w.input(b.function, w.origin, w.origin, w.token, []byte{1})
	p, pa, sa = qualF1SupplyPrepare(t, w, b, in)
	qualF1SupplyRefused(t, w, b, in, p, pa, sa) // cap not replenished
	require.Equal(t, uint64(5), w.recordsSupply(t).accounting.cumulativeIssued.Uint64())
}

func TestQualF1SP249TerminalClass(t *testing.T) {
	w := qualOwnedSupplyNewPlan(t, core.Fungible, false)
	w.setup.h.fields.closurePlan = []byte("burn-and-retire")
	w.begin(t)
	b := qualF1SupplyBody(t, w, supplyOrdinaryIncrease, core.BuiltInFunctionESDTLocalMint, 0, 0, 3)
	in := w.input(b.function, w.origin, w.origin, w.token, []byte{3})
	p, pa, sa := qualF1SupplyPrepare(t, w, b, in)
	require.NoError(t, qualF1SupplyExecute(t, w, b, in, p, pa, sa))
	w.refresh(t)
	b = qualF1SupplyBody(t, w, supplyTerminalDecrease, core.BuiltInFunctionESDTLocalBurn, 1, 0, 2)
	in = w.input(b.function, w.origin, w.origin, w.token, []byte{2})
	p, pa, sa = qualF1SupplyPrepare(t, w, b, in)
	qualF1SupplyRefused(t, w, b, in, p, pa, sa) // not in wind-down
	local := &qualNativeStore{AccountsAdapter: w.db}
	qualRecordPut(t, local, append([]byte(registrationActivationPrefix), w.token...), qualLifecycleParent(w.token, w.setup.x.f.owner.id, "WindDownDeny"))
	qualRecordPut(t, local, append([]byte(lifecycleRecordPrefix), qualRecordFrame(w.token)...), qualRecordFrame(w.token, certificateNumber(1), []byte("WIND_DOWN")))
	p.p.positive = 0
	p.p.factors = ordinarySupplyFactorTable{}
	p.p.ownershipClear = false
	valid := p.p
	for _, mutate := range []func(*supplyActionPolicy){
		func(p *supplyActionPolicy) { p.terminalFlag = false }, func(p *supplyActionPolicy) { p.retireProgramInProgress = false },
		func(p *supplyActionPolicy) { p.retirement = []byte("other") }, func(p *supplyActionPolicy) { p.tokenSupplyDecreaseClear = false },
		func(p *supplyActionPolicy) { p.fulfilmentBound = false }, func(p *supplyActionPolicy) { p.nativeOriginSigned = false },
	} {
		p.p = valid
		mutate(&p.p)
		qualF1SupplyRefused(t, w, b, in, p, pa, sa)
	}
	p.p = valid
	require.NoError(t, qualF1SupplyExecute(t, w, b, in, p, pa, sa))
	w.refresh(t)
	require.Equal(t, uint64(3), w.recordsSupply(t).accounting.cumulativeIssued.Uint64())
	require.Equal(t, uint64(1), w.recordsSupply(t).accounting.liveSupply.Uint64())
	require.Equal(t, uint64(2), w.recordsSupply(t).accounting.nextSupplyNonce)
	// The fixed terminal predicate is independent of signature presence;
	// unsigned execution remains closed pending the reviewed carrier.
	p.p.nativeOriginSigned = false
	view := lifecycleReadView{token: b.token, cebHash: b.cebHash, supplyOrigin: b.origin, cebEpoch: b.epoch, tokenType: b.family, activation: "WindDownDeny", lifecycle: "WIND_DOWN", closurePlan: []byte("burn-and-retire")}
	require.NoError(t, checkSupplyActionPolicy(b, view, p.p))
}

func TestQualF1SP249BodyAndEffectBinding(t *testing.T) {
	w := qualOwnedSupplyNew(t, core.Fungible)
	w.begin(t)
	codec := w.reader.current.current.codec
	b := qualF1SupplyBody(t, w, supplyOrdinaryIncrease, core.BuiltInFunctionESDTLocalMint, 0, 0, 1)
	in := w.input(b.function, w.origin, w.origin, w.token, []byte{1})
	d, err := exactSupplyBody(codec, b, in, 32)
	require.NoError(t, err)
	for _, mutate := range []func(*supplyActionBody, *vmcommon.ContractCallInput){
		func(b *supplyActionBody, in *vmcommon.ContractCallInput) { b.class = 0 },
		func(b *supplyActionBody, in *vmcommon.ContractCallInput) { b.quantity = big.NewInt(0) },
		func(b *supplyActionBody, in *vmcommon.ContractCallInput) { b.previousNonce = 1 },
		func(b *supplyActionBody, in *vmcommon.ContractCallInput) { b.retirement = []byte("not ordinary") },
		func(b *supplyActionBody, in *vmcommon.ContractCallInput) {
			in.RecipientAddr = bytes.Repeat([]byte{2}, 32)
		},
		func(b *supplyActionBody, in *vmcommon.ContractCallInput) { in.CallerAddr = bytes.Repeat([]byte{2}, 32) },
		func(b *supplyActionBody, in *vmcommon.ContractCallInput) {
			in.Arguments = [][]byte{w.token, make([]byte, codec.maxBytes)}
		},
		func(b *supplyActionBody, in *vmcommon.ContractCallInput) { b.schema = make([]byte, codec.maxBytes) },
		func(b *supplyActionBody, in *vmcommon.ContractCallInput) {
			in.Arguments = [][]byte{w.token, make([]byte, codec.maxBytes-100)}
		},
	} {
		x, y := b, *in
		mutate(&x, &y)
		_, err := exactSupplyBody(codec, x, &y, 32)
		require.Error(t, err)
	}
	create := qualF1SupplyBody(t, w, supplyOrdinaryIncrease, core.BuiltInFunctionESDTNFTCreate, 0, 1, 1)
	createIn := w.input(create.function, w.origin, w.origin, w.token, []byte{1}, []byte("name"), nil, nil, nil, []byte("uri"))
	create.previousNonce = 1
	_, err = exactSupplyBody(codec, create, createIn, 32)
	require.Error(t, err)
	g := &verifiedSupplyEffectGate{b, d, codec, 32}
	_, err = g.ClassifySupply("other", b.token)
	require.Error(t, err)
	fx := vmcommon.DRWASupplyEffect{TokenIdentifier: b.token, RoleAddress: b.origin, TokenType: b.family, Quantity: big.NewInt(2)}
	require.Error(t, g.CheckSupply(b.function, fx, in))
	fx.Quantity = big.NewInt(1)
	changed := w.input(b.function, w.origin, w.origin, w.token, []byte{2})
	require.Error(t, g.CheckSupply(b.function, fx, changed))
	require.NoError(t, g.CheckSupply(b.function, fx, in))
	var nilGate *verifiedSupplyEffectGate
	require.True(t, nilGate.IsInterfaceNil())
	p, pa, sa := qualF1SupplyPrepare(t, w, b, in)
	view := lifecycleReadView{token: b.token, cebHash: b.cebHash, supplyOrigin: b.origin, cebEpoch: b.epoch, tokenType: b.family, activation: "Active", lifecycle: "SETUP"}
	p.p.metadataClear = false
	create.previousNonce = 0
	require.Error(t, checkSupplyActionPolicy(create, view, p.p))
	bad := b
	bad.class = 0
	require.Error(t, checkSupplyActionPolicy(bad, view, p.p))
	var noOperation *supplyNativeOperation
	_, err = noOperation.executeVerifiedSupply(nil, w.reader, w.setup.context, in, b, p, pa, sa, nil)
	require.Error(t, err)
	op, err := newSupplyNativeOperation(w.args, in.Function)
	require.NoError(t, err)
	_, err = op.executeVerifiedSupply(nil, w.reader, w.setup.context, nil, b, p, pa, sa, nil)
	require.Error(t, err)
}

func TestQualF1SP249OriginOnlyAcrossThreeShards(t *testing.T) {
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
			p, pa, sa := qualF1SupplyPrepare(t, w, b, in)
			if offset == 0 {
				require.NoError(t, qualF1SupplyExecute(t, w, b, in, p, pa, sa))
				w.refresh(t)
				require.Equal(t, uint64(2), w.recordsSupply(t).accounting.liveSupply.Uint64())
				w.positions(t, 1, 2)
			} else {
				require.Empty(t, w.host.supply)
				w.positions(t, 0, 0)
				qualF1SupplyRefused(t, w, b, in, p, pa, sa)
			}
		})
	}
}

// The same terminal class is exercised for the six nonce-based families;
// the ordinary class cannot inherit the terminal waiver in WIND_DOWN.
func TestQualF1SP249TerminalNonceFamilies(t *testing.T) {
	for _, family := range []core.ESDTType{core.NonFungibleV2, core.SemiFungible, core.MetaFungible, core.DynamicNFT, core.DynamicSFT, core.DynamicMeta} {
		t.Run(family.String(), func(t *testing.T) {
			w := qualOwnedSupplyNewPlan(t, family, false)
			w.setup.h.fields.closurePlan = []byte("burn-and-retire")
			w.begin(t)
			qty := uint64(3)
			if uniqueNonceFamily(family) {
				qty = 1
			}
			b := qualF1SupplyBody(t, w, supplyOrdinaryIncrease, core.BuiltInFunctionESDTNFTCreate, 0, 1, qty)
			in := w.input(b.function, w.origin, w.origin, w.token, []byte{byte(qty)}, []byte("name"), nil, nil, nil, []byte("uri"))
			p, pa, sa := qualF1SupplyPrepare(t, w, b, in)
			require.NoError(t, qualF1SupplyExecute(t, w, b, in, p, pa, sa))
			w.refresh(t)
			local := &qualNativeStore{AccountsAdapter: w.db}
			qualRecordPut(t, local, append([]byte(registrationActivationPrefix), w.token...), qualLifecycleParent(w.token, w.setup.x.f.owner.id, "WindDownDeny"))
			qualRecordPut(t, local, append([]byte(lifecycleRecordPrefix), qualRecordFrame(w.token)...), qualRecordFrame(w.token, certificateNumber(1), []byte("WIND_DOWN")))
			b = qualF1SupplyBody(t, w, supplyOrdinaryDecrease, core.BuiltInFunctionESDTNFTBurn, 1, 1, qty)
			in = w.input(b.function, w.origin, w.origin, w.token, []byte{1}, []byte{byte(qty)})
			p, pa, sa = qualF1SupplyPrepare(t, w, b, in)
			qualF1SupplyRefused(t, w, b, in, p, pa, sa)
			b = qualF1SupplyBody(t, w, supplyTerminalDecrease, core.BuiltInFunctionESDTNFTBurn, 1, 1, qty)
			p, pa, sa = qualF1SupplyPrepare(t, w, b, in)
			p.p.positive = 0
			p.p.factors = ordinarySupplyFactorTable{}
			p.p.tokenSupplyDecreaseClear = false
			qualF1SupplyRefused(t, w, b, in, p, pa, sa)
			p.p.tokenSupplyDecreaseClear = true
			require.NoError(t, qualF1SupplyExecute(t, w, b, in, p, pa, sa))
			w.refresh(t)
			value := w.recordsSupply(t)
			require.Equal(t, qty, value.accounting.cumulativeIssued.Uint64())
			require.Zero(t, value.accounting.liveSupply.Sign())
			require.Equal(t, uint64(2), value.accounting.nextSupplyNonce)
			require.Empty(t, w.host.positions)
			require.NoError(t, w.owner.Abort())
		})
	}
}

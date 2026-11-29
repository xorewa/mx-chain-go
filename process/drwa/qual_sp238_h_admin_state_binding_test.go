package drwa

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmData "github.com/multiversx/mx-chain-core-go/data/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Part A L2358 ("registration/profile-bound token-admin state commitment")
// and AR-26, L2372 ("A missing record is not positive proof of normalized
// false burn-for-all state"), at the credit of a shard. The presenter
// carries the applied-leg items the shard hashed; the metachain credits the
// shard only when they are exactly the items of the effects its own
// readiness record names, under the keys it derives itself, each the
// envelope of that effect's leg for this shard and this token.
func TestQualSP238CreditBindsTheTokenAdminStateToTheRegistrationsEffects(t *testing.T) {
	p := sp238PresentedNew(t)
	a := p.shard(1, 41, nil)
	good := p.extra(a)
	// The shard committed to these items; the metachain's own knowledge of
	// the registration's effects decides.
	p.readiness.refuse = "unset leg applied"
	p.refused("the unset item is not the envelope of this registration's leg", a, good)
	p.readiness.refuse = "type leg applied"
	p.refused("the type item is not the envelope of this registration's leg", a, good)
	p.readiness.refuse = ""
	p.readiness.keyPrefix = "another "
	p.refused("the items are under keys that are not this registration's", a, good)
	p.readiness.keyPrefix = ""
	p.readiness.appliedErr = ErrBurnForAllNotReady
	p.refused("the metachain cannot derive the leg", a, good)
	p.readiness.appliedErr = nil
	ids := p.readiness.ids
	p.readiness.ids = ids[1:]
	p.refused("the registration has one effect and the shard committed to two", a, good)
	p.readiness.ids = append(append([][]byte(nil), ids...), []byte("a third effect"))
	p.refused("a readiness record of three effects", a, good)
	p.readiness.ids = nil
	p.refused("a readiness record without effects", a, good)
	p.readiness.ids = ids
	p.readiness.effectsErr = ErrBurnForAllNotReady
	p.refused("the readiness record cannot be read", a, good)
	p.readiness.effectsErr = nil
	// Not the items the shard committed to.
	for label, items := range map[string][]byte{
		"no items":            nil,
		"items that are none": []byte("items"),
		"only the hash":       qualA38Hash(good[3]),
		"the unset item only": qualRecordFrame(nil, []byte("applied key of unset effect"), []byte("unset leg applied")),
	} {
		extra := append([][]byte(nil), good...)
		extra[3] = items
		p.refused(label, a, extra)
	}
	require.NoError(t, p.present(a, good))
	require.Equal(t, 1, p.credited())

	// A family without a type leg: one effect, the first field empty.
	one := sp238PresentedNew(t)
	one.b.call.effects[0] = nil
	one.readiness.ids = [][]byte{[]byte("unset effect")}
	b := one.shard(2, 42, nil)
	extra := one.extra(b)
	two := extra[3]
	extra[3] = qualRecordFrame(nil, []byte("applied key of unset effect"), []byte("unset leg applied"))
	with := append([][]byte(nil), extra...)
	with[3] = two
	one.refused("two effects' items where the registration has one", b, with)
	require.NoError(t, one.present(b, extra))
	require.Equal(t, 1, one.credited())
}

// The metachain's own knowledge of a shard's applied-leg item, over the real
// owners: for each of the registered token's effects and each shard, the key
// it derives is the key the shard's real destination wrote, and the envelope
// the shard holds is admitted; every other effect, shard, token or value is
// refused.
func TestQualSP238MetachainKnowsEachShardsAppliedLegItem(t *testing.T) {
	c := sp238ChainNew(t)
	c.ready()
	ids, err := c.readiness.Effects(c.token)
	require.NoError(t, err)
	require.Len(t, ids, 2)
	values := map[string][]byte{}
	for shard := uint32(0); shard < 3; shard++ {
		for i, id := range ids {
			key, value, appliedErr := c.shards[shard].function.AppliedLeg(id)
			require.NoError(t, appliedErr)
			require.NotEmpty(t, value, "the item is positively present on the shard")
			derived, legErr := c.readiness.AppliedLeg(c.token, id, shard, value)
			require.NoError(t, legErr, "shard %d effect %d", shard, i)
			require.Equal(t, key, derived, "shard %d effect %d", shard, i)
			values[string([]byte{byte(shard), byte(i)})] = value
		}
	}
	own := values[string([]byte{1, 1})]
	for label, call := range map[string]func() ([]byte, error){
		"another shard's envelope": func() ([]byte, error) {
			return c.readiness.AppliedLeg(c.token, ids[1], 1, values[string([]byte{2, 1})])
		},
		"the other effect's envelope": func() ([]byte, error) {
			return c.readiness.AppliedLeg(c.token, ids[1], 1, values[string([]byte{1, 0})])
		},
		"another token":                     func() ([]byte, error) { return c.readiness.AppliedLeg([]byte("OTHER-abcdef"), ids[1], 1, own) },
		"an effect that is not the token's": func() ([]byte, error) { return c.readiness.AppliedLeg(c.token, qualA38Hash([]byte("effect")), 1, own) },
		"a short effect identifier":         func() ([]byte, error) { return c.readiness.AppliedLeg(c.token, ids[1][:31], 1, own) },
		"a shard the network has not":       func() ([]byte, error) { return c.readiness.AppliedLeg(c.token, ids[1], 3, own) },
		"no value":                          func() ([]byte, error) { return c.readiness.AppliedLeg(c.token, ids[1], 1, nil) },
		"a value that is no envelope":       func() ([]byte, error) { return c.readiness.AppliedLeg(c.token, ids[1], 1, []byte("applied")) },
		"an envelope with one byte changed": func() ([]byte, error) {
			changed := bytes.Clone(own)
			changed[len(changed)-1] ^= 1
			// The byte is of the envelope's last field (its work limit): the
			// envelope still decodes and still names this leg. What refuses it
			// at credit is the shard's commitment, tested with the presenter.
			key, legErr := c.readiness.AppliedLeg(c.token, ids[1], 1, changed)
			if legErr == nil {
				return key, ErrBurnForAllNotReady
			}
			return key, legErr
		},
	} {
		_, callErr := call()
		require.ErrorIs(t, callErr, ErrBurnForAllNotReady, label)
	}
	var none *BurnForAllReadiness
	_, err = none.AppliedLeg(c.token, ids[1], 1, own)
	require.ErrorIs(t, err, ErrBurnForAllNotReady)
}

// AR-26, the families. For each family a registration admits, on a shard on
// which the native type function is active: the shard acknowledges the
// bootstrap state only with the family's own type byte in its native global
// item, the burn-for-all flag clear in that item, and the burn-normalisation
// leg applied; with the item of any other family, with no item, with the
// flag set, or without the applied leg, it acknowledges nothing. On a shard
// on which the native type function is not active, the item may be absent or
// carry no type; the burn-normalisation leg's applied item is required all
// the same, so the acknowledged false state never rests on a missing record.
func TestQualSP238BootstrapStateOfEveryFamily(t *testing.T) {
	families := []string{core.FungibleESDT, core.NonFungibleESDTv2, core.MetaESDT, core.SemiFungibleESDT, core.DynamicNFTESDT,
		core.DynamicSFTESDT, core.DynamicMetaESDT}
	require.Len(t, burnReadinessTypeByte, len(families), "every family the readiness owner admits is in this test")
	for _, family := range families {
		typeByte, admitted := burnReadinessTypeByte[family]
		require.True(t, admitted, family)
		build := func(required bool, item []byte, change func(b *sp238Bootstrap)) (*sp238Bootstrap, error) {
			b := sp238BootstrapOfFamily(t, family)
			b.required = required
			qualRecordPut(t, b.store, b.typeKey, item)
			if change != nil {
				change(b)
			}
			_, err := b.store.Commit()
			require.NoError(t, err)
			_, err = b.owner().Apply(b.call)
			return b, err
		}
		b, err := build(true, []byte{0, typeByte}, nil)
		require.NoError(t, err, family)
		require.Equal(t, b.expected([]byte{0, typeByte}, 0), b.value(b.stateKey()), family)
		require.NotEmpty(t, b.value(b.ackKey()), family)
		for _, other := range families {
			if other == family {
				continue
			}
			b, err = build(true, []byte{0, burnReadinessTypeByte[other]}, nil)
			require.ErrorIs(t, err, ErrTokenTypeNotMaterialized, "%s with the item of %s", family, other)
			require.Empty(t, b.value(b.stateKey()))
			require.Empty(t, b.value(b.ackKey()))
		}
		for label, refused := range map[string]struct {
			required bool
			item     []byte
			change   func(b *sp238Bootstrap)
		}{
			"no item where the type function is active":     {required: true},
			"no type where the type function is active":     {required: true, item: []byte{0, 0}},
			"burn-for-all set":                              {required: true, item: []byte{4, typeByte}},
			"burn-for-all set, type function not active":    {item: []byte{4, 0}},
			"the normalisation leg not applied":             {required: true, item: []byte{0, typeByte}, change: func(b *sp238Bootstrap) { delete(b.applied.items, "unset effect") }},
			"no item and the normalisation leg not applied": {change: func(b *sp238Bootstrap) { delete(b.applied.items, "unset effect") }},
			"no item and no normalisation effect named":     {change: func(b *sp238Bootstrap) { b.call.effects[1] = nil }},
		} {
			b, err = build(refused.required, refused.item, refused.change)
			require.Error(t, err, "%s: %s", family, label)
			require.Empty(t, b.value(b.stateKey()), "%s: %s", family, label)
			require.Empty(t, b.value(b.ackKey()), "%s: %s", family, label)
		}
		// The type function not active: absent, or present without a type.
		for _, item := range [][]byte{nil, {0, 0}, {0, typeByte}} {
			b, err = build(false, item, nil)
			require.NoError(t, err, family)
			require.Equal(t, b.expected(item, 0), b.value(b.stateKey()), family)
		}
	}
}

// sp238BootstrapOfFamily is sp238BootstrapNew for an intent of family.
func sp238BootstrapOfFamily(t *testing.T, family string) *sp238Bootstrap {
	t.Helper()
	b := sp238BootstrapNew(t)
	w, c := b.w, b.w.x.codec
	fields := qualA38Split(w.ctx.intentBody)
	fields[4] = []byte(family)
	body := qualRecordFrame(fields...)
	digest := qualA38Hash(qualRecordFrame([]byte("DRWA/BOOTSTRAP_INTENT_PAYLOAD/v1"), body))
	id := qualA38Hash(qualRecordFrame([]byte("DRWA/BOOTSTRAP_INTENT/v1"), w.ctx.network, w.ctx.issuer, w.ctx.programme, fields[3], digest))
	intent, err := c.codec.decodeIntentRecord(id, qualRecordFrame(body, []byte("CONSUMED"), b.call.token))
	require.NoError(t, err)
	bodies, err := newAuthorityBodyCodec(c.source, authorityBodyBounds{c.bounds.bytes, c.bounds.fieldBytes, c.bounds.roleBytes, c.bounds.maxMembers})
	require.NoError(t, err)
	tr, err := bootstrapReadinessTransition(c.codec, bodies, b.call.token, intent, b.call.manager, 3)
	require.NoError(t, err)
	b.binding = qualRecordFrame(tr.context.family, tr.action, tr.digest, tr.context.phase, b.call.token, qualA38U64(1), tr.target, tr.dependencies,
		tr.requiredSet, qualRecordFrame([]byte{0, 0, 0, 0}, []byte{0, 0, 0, 1}, []byte{0, 0, 0, 2}), tr.context.lineage, tr.context.predecessor)
	b.call.binding, b.call.intentID, b.call.family = b.binding, id, []byte(family)
	return b
}

// A store fault at any read or account load of the metachain's bootstrap
// producer refuses the replication, the redrive and the outcome with nothing
// sent; and at the credit of a shard it credits nothing. After the fault the
// same operation succeeds.
func TestQualSP238BootstrapOriginAndCreditRefuseOnEveryStoreFault(t *testing.T) {
	failure := errors.New("selected store fault")
	total := sp279Total(sp238BootstrapPrice, 3)
	steps := map[string]func(o *sp238Origin, output *vmcommon.VMOutput) error{
		"replicate": func(o *sp238Origin, output *vmcommon.VMOutput) error {
			_, err := o.origin.Replicate(output, o.b.call.token, total)
			return err
		},
		"redrive": func(o *sp238Origin, output *vmcommon.VMOutput) error {
			_, err := o.origin.Redrive(output, o.b.call.token, 1, total)
			return err
		},
		"outcome": func(o *sp238Origin, _ *vmcommon.VMOutput) error {
			_, _, _, err := o.origin.Outcome(&vmcommon.ContractCallInput{VMInput: vmcommon.VMInput{CallerAddr: registryDeltaSystemAddress(0),
				CallValue: big.NewInt(0), GasProvided: sp238BootstrapPrice.Success + sp238BootstrapPrice.Completion, CallType: vmData.AsynchronousCallBack,
				Arguments: [][]byte{{byte(vmcommon.Ok)}, []byte(BootstrapStateFunctionName), o.b.call.token}},
				RecipientAddr: bytes.Clone(core.ESDTSCAddress), Function: RegistryAcknowledgmentFunctionName})
			return err
		},
	}
	build := func(step string) *sp238Origin {
		o := sp238OriginNew(t)
		if step != "replicate" {
			_, err := o.origin.Replicate(&vmcommon.VMOutput{}, o.b.call.token, total)
			require.NoError(t, err)
			_, err = o.meta.store.Commit()
			require.NoError(t, err)
		}
		return o
	}
	for step, run := range steps {
		probe := build(step)
		fault, _ := sp238Faulted(probe.meta.store, failure)
		require.NoError(t, run(probe, &vmcommon.VMOutput{}), step)
		reads, loads := fault.reads, fault.loads
		require.Greater(t, reads, 2, step)
		for n := 1; n <= reads+loads; n++ {
			o := build(step)
			f, restore := sp238Faulted(o.meta.store, failure)
			if n <= reads {
				f.failRead = n
			} else {
				f.failLoad = n - reads
			}
			output := &vmcommon.VMOutput{}
			_, journal := qualSP224State(t, o.meta.store)
			require.Error(t, run(o, output), "%s: fault %d of %d", step, n, reads+loads)
			require.Empty(t, output.OutputAccounts, "%s: fault %d", step, n)
			restore()
			require.NoError(t, o.meta.store.RevertToSnapshot(journal))
			require.NoError(t, run(o, &vmcommon.VMOutput{}), "%s: after fault %d", step, n)
		}
	}

	// The credit of a shard.
	probe := sp238PresentedNew(t)
	a := probe.shard(1, 41, nil)
	extra := probe.extra(a)
	fault, _ := sp238Faulted(probe.meta.store, failure)
	require.NoError(t, probe.present(a, extra))
	reads, loads := fault.reads, fault.loads
	require.Greater(t, reads, 3)
	for n := 1; n <= reads+loads; n++ {
		p := sp238PresentedNew(t)
		b := p.shard(1, 41, nil)
		carried := p.extra(b)
		f, restore := sp238Faulted(p.meta.store, failure)
		if n <= reads {
			f.failRead = n
		} else {
			f.failLoad = n - reads
		}
		_, journal := qualSP224State(t, p.meta.store)
		require.Error(t, p.present(b, carried), "credit: fault %d of %d", n, reads+loads)
		restore()
		require.NoError(t, p.meta.store.RevertToSnapshot(journal))
		require.Zero(t, p.credited(), "credit: fault %d", n)
		require.NoError(t, p.present(b, carried), "credit: after fault %d", n)
		require.Equal(t, 1, p.credited())
	}
}

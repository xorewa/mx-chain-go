package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/sharding"
)

func sp238SOk(calls *int, check func(lifecycleReadView)) func(lifecycleReadView) (*vmcommon.VMOutput, error) {
	return func(view lifecycleReadView) (*vmcommon.VMOutput, error) {
		*calls++
		if check != nil {
			check(view)
		}
		return &vmcommon.VMOutput{ReturnCode: vmcommon.Ok}, nil
	}
}

// The lifecycle reader over the node's own host, on the metachain and on an
// execution shard, for both closure plans: the product's own records after a
// real registration and activation are read as Active/SETUP with the fields of
// the real CEB, and nothing is written.
func TestQualSP238SReaderWithTheNodeHostOnMetachainAndShard(t *testing.T) {
	for _, plan := range []string{"burn-and-retire", "preserve-and-close"} {
		t.Run(plan, func(t *testing.T) {
			meta, ceb, _ := sp238SMeta(t, plan, qualContainmentAddress)
			activation := sp238SActivation(meta)
			require.Equal(t, sp238SLifecycle(sp238SToken, 1, "SETUP"), meta.value(sp238SLifecycleKey(sp238SToken)), "activation wrote SETUP")
			nodes := []*sp238SNode{meta}
			for id := uint32(0); id < 3; id++ {
				nodes = append(nodes, sp238SShard(t, id, ceb, activation))
			}
			for _, n := range nodes {
				calls, root, journal := 0, n.root(), n.store.JournalLen()
				require.NoError(t, n.read(ceb, sp238SOk(&calls, func(view lifecycleReadView) {
					require.Equal(t, []byte(sp238SToken), view.token)
					require.Equal(t, uint64(1), view.cebEpoch)
					require.Equal(t, ceb.hash, view.cebHash)
					require.Equal(t, "Active", view.activation)
					require.Equal(t, "SETUP", view.lifecycle)
					require.Equal(t, []byte(plan), view.closurePlan)
					require.Equal(t, qualContainmentAddress, view.supplyOrigin)
					require.Equal(t, ceb.body.supplyOriginShard, view.supplyOriginShard)
					require.Equal(t, uint32(core.Fungible), view.tokenType)
				})), "node %d", n.shard)
				require.Equal(t, 1, calls)
				require.Equal(t, root, n.root())
				require.Equal(t, journal, n.store.JournalLen())
			}
		})
	}
}

// Membership has one source per node. On an execution shard the reader takes
// it from the shard registry's own item and refuses, exactly as the metachain
// path refuses its own cases: no item, an item of another value, another
// token's item, the metachain's member record alone, BootstrapDeny, RetiredDeny,
// no activation record, another token's record and a record that does not
// decode. On the metachain nothing changes: the shard's item neither replaces
// the registry member record nor is needed.
func TestQualSP238SShardMembershipAndActivationRefusals(t *testing.T) {
	meta, ceb, x := sp238SMeta(t, "burn-and-retire", qualContainmentAddress)
	activation := sp238SActivation(meta)
	token := []byte(sp238SToken)
	activationKey := append([]byte(registrationActivationPrefix), token...)
	metaMember := append([]byte(registryMemberKeyPrefix), token...)
	other := []byte("OTHER-abcdef")

	cases := map[string]func(n *sp238SNode){
		"no member item":               func(n *sp238SNode) { n.put(shardMemberKey(token), nil) },
		"member item of another value": func(n *sp238SNode) { n.put(shardMemberKey(token), []byte{2}) },
		"member item too long":         func(n *sp238SNode) { n.put(shardMemberKey(token), []byte{1, 1}) },
		"only another token's item": func(n *sp238SNode) {
			n.put(shardMemberKey(token), nil)
			n.put(shardMemberKey(other), []byte{1})
		},
		"only the metachain's member record": func(n *sp238SNode) {
			n.put(shardMemberKey(token), nil)
			n.put(metaMember, []byte{1})
		},
		"BootstrapDeny": func(n *sp238SNode) {
			n.put(activationKey, qualRecordFrame(token, x.f.owner.id, []byte("BootstrapDeny")))
		},
		"RetiredDeny": func(n *sp238SNode) {
			n.put(activationKey, qualRecordFrame(token, x.f.owner.id, []byte("RetiredDeny"), []byte("a"), []byte("b"), []byte("c"), []byte("d")))
		},
		"no activation record": func(n *sp238SNode) { n.put(activationKey, nil) },
		"another token's activation record": func(n *sp238SNode) {
			n.put(activationKey, qualRecordFrame(other, x.f.owner.id, []byte("Active"), blake2b.NewBlake2b().Compute("c")))
		},
		"an intent identifier of another width": func(n *sp238SNode) {
			n.put(activationKey, qualRecordFrame(token, []byte("short"), []byte("Active"), blake2b.NewBlake2b().Compute("c")))
		},
		"Active without its commitment": func(n *sp238SNode) { n.put(activationKey, qualRecordFrame(token, x.f.owner.id, []byte("Active"))) },
		"an unknown state": func(n *sp238SNode) {
			n.put(activationKey, qualRecordFrame(token, x.f.owner.id, []byte("Open"), blake2b.NewBlake2b().Compute("c")))
		},
		"bytes that are no record": func(n *sp238SNode) { n.put(activationKey, []byte{0xff, 0xff, 0xff}) },
	}
	for label, alter := range cases {
		t.Run(label, func(t *testing.T) {
			n := sp238SShard(t, 1, ceb, activation)
			calls := 0
			require.NoError(t, n.read(ceb, sp238SOk(&calls, nil)), "the unaltered shard reads")
			alter(n)
			root := n.root()
			require.Error(t, n.read(ceb, sp238SOk(&calls, nil)))
			require.Equal(t, 1, calls, "the consumer is not entered")
			require.Equal(t, root, n.root())
		})
	}

	// The metachain path: its own member record decides, the shard item does not.
	calls := 0
	require.Empty(t, meta.value(shardMemberKey(token)), "the metachain holds no shard item")
	require.NoError(t, meta.read(ceb, sp238SOk(&calls, nil)))
	meta.put(shardMemberKey(token), []byte{1})
	meta.put(metaMember, nil)
	require.Error(t, meta.read(ceb, sp238SOk(&calls, nil)), "a shard item does not stand for the registry member record")
	require.Equal(t, 1, calls)
}

// VerifyLifecycle of the node's host, called as the reader calls it: the exact
// bytes of the node's own records in the node's own evaluated header are
// accepted; every other input is refused, each altered alone.
func TestQualSP238SVerifyLifecycleOfTheNodeHost(t *testing.T) {
	meta, ceb, x := sp238SMeta(t, "burn-and-retire", qualContainmentAddress)
	token := []byte(sp238SToken)
	activation := sp238SActivation(meta)
	shard := sp238SShard(t, 2, ceb, activation)
	lifecycle := sp238SLifecycle(sp238SToken, 1, "SETUP")
	hash := func(v string) []byte { return blake2b.NewBlake2b().Compute(v) }
	activationKey := append([]byte(registrationActivationPrefix), token...)
	pointerKey := append([]byte(currentLocalPointerPrefix), qualRecordFrame(token)...)
	bodyKey := append([]byte(currentLocalBodyPrefix), qualRecordFrame(token, []byte{0, 0, 0, 0, 0, 0, 0, 1})...)

	for _, n := range []*sp238SNode{meta, shard} {
		verify := func() error {
			return n.host.VerifyLifecycle(bytes.Clone(token), 1, bytes.Clone(ceb.hash), bytes.Clone(activation), bytes.Clone(lifecycle), n.context)
		}
		require.NoError(t, verify(), "node %d", n.shard)
		root := n.root()

		// The call's own arguments.
		for label, err := range map[string]error{
			"no context":              n.host.VerifyLifecycle(token, 1, ceb.hash, activation, lifecycle, nil),
			"epoch zero":              n.host.VerifyLifecycle(token, 0, ceb.hash, activation, lifecycle, n.context),
			"another epoch":           n.host.VerifyLifecycle(token, 2, ceb.hash, activation, lifecycle, n.context),
			"no token identifier":     n.host.VerifyLifecycle([]byte("token"), 1, ceb.hash, activation, lifecycle, n.context),
			"a token over the bound":  n.host.VerifyLifecycle(append(bytes.Repeat([]byte("A"), 5000), []byte("-abcdef")...), 1, ceb.hash, activation, lifecycle, n.context),
			"another token":           n.host.VerifyLifecycle([]byte("OTHER-abcdef"), 1, ceb.hash, activation, lifecycle, n.context),
			"a hash of another width": n.host.VerifyLifecycle(token, 1, ceb.hash[:31], activation, lifecycle, n.context),
			"another CEB hash":        n.host.VerifyLifecycle(token, 1, hash("other"), activation, lifecycle, n.context),
			"other activation bytes":  n.host.VerifyLifecycle(token, 1, ceb.hash, qualRecordFrame(token, x.f.owner.id, []byte("Active"), hash("other")), lifecycle, n.context),
			"other lifecycle bytes":   n.host.VerifyLifecycle(token, 1, ceb.hash, activation, sp238SLifecycle(sp238SToken, 1, "OPEN"), n.context),
		} {
			require.Error(t, err, "node %d: %s", n.shard, label)
		}

		// The node's own records, each altered alone and restored.
		type change struct {
			label      string
			key, value []byte
			with       [2][]byte // activation and lifecycle bytes offered, nil = the originals
		}
		sealedOther := sp238SLifecycle(sp238SToken, 2, "SETUP")
		windDown := sp238SLifecycle(sp238SToken, 1, "WIND_DOWN")
		bootstrap := qualRecordFrame(token, x.f.owner.id, []byte("BootstrapDeny"))
		for _, c := range []change{
			{label: "no activation record", key: activationKey},
			{label: "BootstrapDeny held and offered", key: activationKey, value: bootstrap, with: [2][]byte{bootstrap, nil}},
			{label: "no lifecycle record", key: sp238SLifecycleKey(sp238SToken)},
			{label: "a lifecycle record of another epoch, held and offered", key: sp238SLifecycleKey(sp238SToken), value: sealedOther, with: [2][]byte{nil, sealedOther}},
			{label: "a phase the activation state does not allow, held and offered", key: sp238SLifecycleKey(sp238SToken), value: windDown, with: [2][]byte{nil, windDown}},
			{label: "lifecycle bytes that are no record, held and offered", key: sp238SLifecycleKey(sp238SToken), value: []byte{0xff}, with: [2][]byte{nil, {0xff}}},
			{label: "no current pointer", key: pointerKey},
			{label: "a pointer of another hash", key: pointerKey, value: qualRecordFrame([]byte{0, 0, 0, 0, 0, 0, 0, 1}, hash("other"))},
			{label: "a pointer of another epoch", key: pointerKey, value: qualRecordFrame([]byte{0, 0, 0, 0, 0, 0, 0, 2}, ceb.hash)},
			{label: "a pointer that is no record", key: pointerKey, value: []byte{0xff}},
			{label: "no body", key: bodyKey},
			{label: "another body", key: bodyKey, value: []byte("another body")},
		} {
			old := n.value(c.key)
			n.put(c.key, c.value)
			a, l := activation, lifecycle
			if c.with[0] != nil {
				a = c.with[0]
			}
			if c.with[1] != nil {
				l = c.with[1]
			}
			require.Error(t, n.host.VerifyLifecycle(token, 1, ceb.hash, a, l, n.context), "node %d: %s", n.shard, c.label)
			n.put(c.key, old)
			require.NoError(t, verify(), "node %d restored after %s", n.shard, c.label)
		}
		require.Equal(t, root, n.root(), "the host writes nothing")
	}

	// A context of another node, and one that is no longer the evaluated one.
	require.Error(t, meta.host.VerifyLifecycle(token, 1, ceb.hash, activation, lifecycle, shard.context), "a shard's context on the metachain")
	require.Error(t, shard.host.VerifyLifecycle(token, 1, ceb.hash, activation, lifecycle, meta.context), "the metachain's context on a shard")
	wrong, err := sharding.NewMultiShardCoordinator(3, 0)
	require.NoError(t, err)
	foreign, err := newSetupCurrentHost(shard.codec, shard.hook, wrong)
	require.NoError(t, err)
	require.Error(t, foreign.VerifyLifecycle(token, 1, ceb.hash, activation, lifecycle, shard.context), "a header of another shard than the node's")

	// A time source that holds no evaluated header: nothing is in execution.
	idle, _ := qualT42Hook(t, shard.store, 2, true)
	outside, err := newSetupCurrentHost(shard.codec, idle, shard.coord)
	require.NoError(t, err)
	require.Error(t, outside.VerifyLifecycle(token, 1, ceb.hash, activation, lifecycle, shard.context), "no block in execution")

	// The metachain's own lineage: the association and the consumed intent.
	associationKey := append([]byte(registrationAssociationPrefix), token...)
	intentKey := append([]byte(registrationIntentPrefix), x.f.owner.id...)
	otherIntent := qualRecordFrame(token, hash("another intent"), []byte("Active"), hash("c"))
	for _, c := range []struct {
		label      string
		key, value []byte
		activation []byte
	}{
		{label: "no association", key: associationKey},
		{label: "no intent", key: intentKey},
		{label: "an Active record of another intent, held and offered", key: activationKey, value: otherIntent, activation: otherIntent},
	} {
		old := meta.value(c.key)
		meta.put(c.key, c.value)
		a := activation
		if c.activation != nil {
			a = c.activation
		}
		require.Error(t, meta.host.VerifyLifecycle(token, 1, ceb.hash, a, lifecycle, meta.context), c.label)
		meta.put(c.key, old)
	}
	require.NoError(t, meta.host.VerifyLifecycle(token, 1, ceb.hash, activation, lifecycle, meta.context))
	// A shard holds no association and no intent, and needs none.
	require.Empty(t, shard.value(associationKey))
	require.Empty(t, shard.value(intentKey))
}

// The host is built only over the node's own store and time source.
func TestQualSP238SNodeHostConstruction(t *testing.T) {
	meta, ceb, _ := sp238SMeta(t, "burn-and-retire", qualContainmentAddress)
	shard := sp238SShard(t, 0, ceb, sp238SActivation(meta))
	_, err := newSetupCurrentHost(nil, meta.hook, meta.coord)
	require.Error(t, err, "no codec")
	_, err = newSetupCurrentHost(meta.codec, nil, meta.coord)
	require.Error(t, err, "no time source")
	_, err = newSetupCurrentHost(meta.codec, meta.hook, nil)
	require.Error(t, err, "no coordinator")
	_, err = newSetupCurrentHost(meta.codec, shard.hook, meta.coord)
	require.Error(t, err, "the time source of another store")
	var none *setupCurrentHost
	require.True(t, none.IsInterfaceNil())

	// The decoder side is the one CEB decoder's: the same references and the
	// one dependency commitment.
	references, err := meta.host.Dependencies(ceb.raw)
	require.NoError(t, err)
	require.Len(t, references, len(ceb.references))
	for i, r := range references {
		require.Equal(t, ceb.references[i], LocalDependencyReference{r.kind, r.id, r.version, r.hash})
		require.NoError(t, meta.host.VerifyDependency(r, ceb.materials[i]))
		require.Error(t, meta.host.VerifyDependency(r, []byte("other material")))
	}
	commitment, err := meta.host.DependencyCommitment(ceb.raw, references)
	require.NoError(t, err)
	require.Equal(t, ceb.commitment(t), commitment)
	_, err = meta.host.Dependencies([]byte("no CEB"))
	require.Error(t, err)
}

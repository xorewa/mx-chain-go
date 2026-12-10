package drwa

import (
	"bytes"
	"encoding/binary"
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// SP2-35 M04 remainder (Pre10, e298aada4e): a protected CEB body that is
// valid for one token, offered or presented under another token's protected
// keys. Every body is offered through the product's replica writer (the
// gate's installDependency/installBody/installCurrent) and read through the
// M04 readers: the gate (VerifyCurrentEpoch, VerifyCurrent) and the lifecycle
// reader (withCurrent over setupCurrentHost). Nothing is planted under a
// protected CEB key by hand.

const claudeM04Other = "OTHER-abcdef"

func claudeM04BodyKey(token []byte, epoch uint64) []byte {
	return append([]byte(currentLocalBodyPrefix), qualRecordFrame(token, binary.BigEndian.AppendUint64(nil, epoch))...)
}

func claudeM04PointerKey(token []byte) []byte {
	return append([]byte(currentLocalPointerPrefix), qualRecordFrame(token)...)
}

// claudeM04Keys are the protected CEB keys of both tokens at epoch 1 and every
// dependency identity of a body.
func claudeM04Keys(c *sp238CEB) [][]byte {
	keys := [][]byte{
		claudeM04PointerKey([]byte(sp238SToken)), claudeM04BodyKey([]byte(sp238SToken), 1),
		claudeM04PointerKey([]byte(claudeM04Other)), claudeM04BodyKey([]byte(claudeM04Other), 1),
	}
	for _, r := range c.references {
		keys = append(keys, append([]byte(currentLocalDependencyPrefix), qualRecordFrame(r.Kind, r.ID, r.Version)...))
	}
	return keys
}

// claudeM04Snapshot records the root, the journal and a copy of every value
// under keys; the returned function asserts all of them are unchanged.
func claudeM04Snapshot(t *testing.T, store *qualNativeStore, keys [][]byte) func(label string) {
	t.Helper()
	read := func() ([]byte, int, [][]byte) {
		root, err := store.RootHash()
		require.NoError(t, err)
		values := make([][]byte, len(keys))
		for i, key := range keys {
			values[i] = bytes.Clone(qualRegistryValue(t, store, string(key)))
		}
		return bytes.Clone(root), store.JournalLen(), values
	}
	root, journal, values := read()
	return func(label string) {
		t.Helper()
		gotRoot, gotJournal, gotValues := read()
		require.Equal(t, root, gotRoot, label)
		require.Equal(t, journal, gotJournal, label)
		require.Equal(t, values, gotValues, label)
	}
}

// claudeM04Exact asserts the exact sentinel, unwrapped.
func claudeM04Exact(t *testing.T, err, sentinel error, label string) {
	t.Helper()
	require.ErrorIs(t, err, sentinel, label)
	require.EqualError(t, err, sentinel.Error(), label)
}

// claudeM04Pair: two genesis CEBs of the same format and dependency set that
// differ in token and programme identifier. shape adapts both (the lifecycle
// node's fungible body with its supply origin); nil keeps the gate fixture.
func claudeM04Pair(t *testing.T, shape func(*cebBody)) (a, b *sp238CEB) {
	t.Helper()
	plan := "preserve-and-close"
	a = sp238NewCEB(t, sp238SToken, 1, plan, shape)
	b = sp238NewCEB(t, claudeM04Other, 1, plan, func(c *cebBody) {
		if shape != nil {
			shape(c)
		}
		c.programID = []byte("programme-2")
	})
	require.NotEqual(t, a.hash, b.hash)
	require.Equal(t, a.commitment(t), b.commitment(t), "one dependency set: only the identity differs")
	return a, b
}

// claudeM04Crafted is a well-formed body of the format whose token field names
// named while every other field is from's.
func claudeM04Crafted(t *testing.T, from *sp238CEB, named string, shape func(*cebBody)) *sp238CEB {
	t.Helper()
	program := bytes.Clone(from.body.programID)
	c := sp238NewCEB(t, string(from.body.token), 1, string(from.body.closurePlan), func(c *cebBody) {
		if shape != nil {
			shape(c)
		}
		c.programID = program
		c.token = []byte(named)
	})
	require.Equal(t, []byte(named), c.body.token)
	return c
}

type claudeM04Case struct {
	name string
	// owner is installed correctly under its own keys first.
	owner *sp238CEB
	// victim is the token whose protected keys receive body.
	victim *sp238CEB
	body   *sp238CEB
}

func claudeM04Cases(t *testing.T, a, b *sp238CEB, shape func(*cebBody)) []claudeM04Case {
	t.Helper()
	namesA := claudeM04Crafted(t, b, sp238SToken, shape)
	namesB := claudeM04Crafted(t, a, claudeM04Other, shape)
	for _, c := range []*sp238CEB{namesA, namesB} {
		require.NotEqual(t, a.hash, c.hash)
		require.NotEqual(t, b.hash, c.hash)
	}
	return []claudeM04Case{
		{"A-body-under-B-keys", a, b, a},
		{"B-body-under-A-keys", b, a, b},
		{"well-formed-body-naming-A-with-B-content-under-B-keys", a, b, namesA},
		{"well-formed-body-naming-B-with-A-content-under-A-keys", b, a, namesB},
	}
}

// installMismatch proves the replica writer refuses a body and pointer under
// another token's keys, before changing any protected value, root or journal.
func claudeM04InstallMismatch(t *testing.T, store *qualNativeStore, gate *LocalDependencyGate, victim, body *sp238CEB) {
	t.Helper()
	same := claudeM04Snapshot(t, store, claudeM04Keys(victim))
	for i, r := range victim.references {
		require.NoError(t, gate.installDependency(r, victim.materials[i]), "same identity, same bytes: idempotent")
		same("dependency duplicate")
	}
	hash, err := gate.installBody(victim.body.token, 1, body.raw)
	claudeM04Exact(t, err, errCurrentLocalDependency, "mismatched body")
	require.Nil(t, hash)
	same("mismatched body")
	claudeM04Exact(t, gate.installCurrent(victim.body.token, 1, body.hash), errCurrentLocalDependency, "mismatched pointer")
	same("mismatched pointer")
	require.Empty(t, qualRegistryValue(t, store, string(claudeM04BodyKey(victim.body.token, 1))))
	require.Empty(t, qualRegistryValue(t, store, string(claudeM04PointerKey(victim.body.token))))
}

func claudeM04ReadsBack(t *testing.T, gate *LocalDependencyGate, c *sp238CEB, same func(string)) {
	t.Helper()
	h, dependency, err := gate.VerifyCurrentEpoch(c.body.token, 1)
	require.NoError(t, err)
	require.Equal(t, c.hash, h)
	require.Equal(t, c.commitment(t), dependency)
	same("read-back " + string(c.body.token))
	require.NoError(t, gate.VerifyCurrent(c.body.token, 1, c.hash, c.commitment(t)))
	same("verify " + string(c.body.token))
}

// The gate refuses a mismatched body and pointer. Reads of the receiving
// token fail closed until its own canonical body is installed; the detached
// decoder independently rejects the mismatched input, and the owner's
// correctly keyed body remains readable.
func TestQualClaudeSP235M04MismatchedBodyOnTheGate(t *testing.T) {
	a, b := claudeM04Pair(t, nil)

	t.Run("correctly-keyed", func(t *testing.T) {
		store := qualRegistrationStore(t, 0)
		gate := sp238Gate(t, store)
		a.install(t, gate, -1)
		b.install(t, gate, -1)
		_, err := store.Commit()
		require.NoError(t, err)
		same := claudeM04Snapshot(t, store, claudeM04Keys(a))
		claudeM04ReadsBack(t, gate, a, same)
		claudeM04ReadsBack(t, gate, b, same)
		// Presented: the other token's hash under each token's keys.
		for _, x := range [][2]*sp238CEB{{a, b}, {b, a}} {
			claudeM04Exact(t, gate.VerifyCurrent(x[0].body.token, 1, x[1].hash, x[1].commitment(t)), errCurrentLocalDependency, "presented")
			same("presented")
		}
	})

	for _, tc := range claudeM04Cases(t, a, b, nil) {
		t.Run(tc.name, func(t *testing.T) {
			store := qualRegistrationStore(t, 0)
			gate := sp238Gate(t, store)
			tc.owner.install(t, gate, -1)
			_, err := store.Commit()
			require.NoError(t, err)
			claudeM04InstallMismatch(t, store, gate, tc.victim, tc.body)
			same := claudeM04Snapshot(t, store, claudeM04Keys(tc.owner))
			victim := tc.victim.body.token

			h, dependency, err := gate.VerifyCurrentEpoch(victim, 1)
			claudeM04Exact(t, err, errCurrentLocalDependency, "epoch read of the receiving token")
			require.Nil(t, h)
			require.Nil(t, dependency)
			same("epoch read")

			claudeM04Exact(t, gate.VerifyCurrent(victim, 1, tc.body.hash, tc.body.commitment(t)), errCurrentLocalDependency, "refused hash")
			same("refused hash")
			claudeM04Exact(t, gate.VerifyCurrent(victim, 1, tc.victim.hash, tc.victim.commitment(t)), errCurrentLocalDependency, "own hash")
			same("own hash")

			// The detached decoder over the exact rejected input, without writing it.
			decoder, err := newCEBDecoder(gate.codec)
			require.NoError(t, err)
			pointer, err := gate.codec.frame(binary.BigEndian.AppendUint64(nil, 1), tc.body.hash)
			require.NoError(t, err)
			claudeM04Exact(t, decoder.VerifyCurrent(victim, pointer, tc.body.raw), errCEBBody, "decoder")
			if bytes.Equal(tc.body.body.token, tc.owner.body.token) {
				require.NoError(t, decoder.VerifyCurrent(tc.body.body.token, pointer, tc.body.raw), "the same bytes are valid for the token they name")
			}
			same("decoder")

			claudeM04ReadsBack(t, gate, tc.owner, same)

			// Repeating the refused pointer cannot create it.
			claudeM04Exact(t, gate.installCurrent(victim, 1, tc.body.hash), errCurrentLocalDependency, "duplicate refused pointer")
			same("duplicate refused pointer")
			h, dependency, err = gate.VerifyCurrentEpoch(victim, 1)
			claudeM04Exact(t, err, errCurrentLocalDependency, "after the refused writes")
			require.Nil(t, h)
			require.Nil(t, dependency)
			same("after")

			// The receiving token's own canonical body can still be installed.
			hash, err := gate.installBody(victim, 1, tc.victim.raw)
			require.NoError(t, err, "own body after refusal")
			require.Equal(t, tc.victim.hash, hash)
			require.NoError(t, gate.installCurrent(victim, 1, tc.victim.hash), "own pointer")
			same = claudeM04Snapshot(t, store, claudeM04Keys(tc.owner))
			claudeM04Exact(t, gate.installCurrent(victim, 1, tc.body.hash), errCurrentLocalDependency, "mismatched pointer over canonical pointer")
			same("mismatched pointer over canonical pointer")
			require.NoError(t, gate.installCurrent(victim, 1, tc.victim.hash), "the exact canonical duplicate pointer is idempotent (A5452)")
			same("duplicate canonical pointer")
			claudeM04ReadsBack(t, gate, tc.victim, same)
			claudeM04ReadsBack(t, gate, tc.owner, same)
		})
	}
}

// Body copied from another token at the same epoch, over a token that already
// holds its own: the writer refuses the conflicting body and the pointer to
// it, a read presenting it is refused, and both tokens still read back their
// own bodies with nothing changed.
func TestQualClaudeSP235M04BodyCopiedOverAnotherTokensBody(t *testing.T) {
	a, b := claudeM04Pair(t, nil)
	store := qualRegistrationStore(t, 0)
	gate := sp238Gate(t, store)
	a.install(t, gate, -1)
	b.install(t, gate, -1)
	_, err := store.Commit()
	require.NoError(t, err)
	same := claudeM04Snapshot(t, store, claudeM04Keys(a))
	for _, tc := range claudeM04Cases(t, a, b, nil) {
		t.Run(tc.name, func(t *testing.T) {
			victim := tc.victim.body.token
			hash, err := gate.installBody(victim, 1, tc.body.raw)
			claudeM04Exact(t, err, errCurrentLocalDependency, "body")
			require.Nil(t, hash)
			same("body")
			claudeM04Exact(t, gate.installCurrent(victim, 1, tc.body.hash), errCurrentLocalDependency, "pointer")
			same("pointer")
			claudeM04Exact(t, gate.VerifyCurrent(victim, 1, tc.body.hash, tc.body.commitment(t)), errCurrentLocalDependency, "presented")
			same("presented")
			claudeM04ReadsBack(t, gate, a, same)
			claudeM04ReadsBack(t, gate, b, same)
		})
	}
}

// claudeM04Replica is what sp238SActivationReplica writes for a second token
// on the same shard node, except the CEB: the member item, the Activation
// replica and the lifecycle record SETUP. The CEB goes through the gate.
func claudeM04Replica(t *testing.T, n *sp238SNode, c *sp238CEB) {
	t.Helper()
	token := c.body.token
	qualRecordPut(t, n.store, shardMemberKey(token), []byte{1})
	qualRecordPut(t, n.store, append([]byte(registrationActivationPrefix), token...),
		qualLifecycleParent(token, sp226Hash([]byte("synthetic M04 intent of "+string(token))), "Active"))
	qualRecordPut(t, n.store, sp238SLifecycleKey(string(token)), sp238SLifecycle(string(token), 1, "SETUP"))
}

func claudeM04Shape(t *testing.T) func(*cebBody) {
	t.Helper()
	origin := sp238SCEB(t, "preserve-and-close", qualContainmentAddress)
	return func(c *cebBody) {
		c.tokenType = origin.body.tokenType
		c.supplyOrigin, c.supplyOriginShard = bytes.Clone(origin.body.supplyOrigin), origin.body.supplyOriginShard
	}
}

func claudeM04Node(t *testing.T, a *sp238CEB) *sp238SNode {
	t.Helper()
	return sp238SShard(t, 0, a, qualLifecycleParent(a.body.token, sp226Hash([]byte("synthetic M04 intent")), "Active"))
}

func claudeM04Reads(t *testing.T, n *sp238SNode, c *sp238CEB, same func(string)) {
	t.Helper()
	calls := 0
	outputs := len(n.boundary.outputs)
	require.NoError(t, n.read(c, sp238SOk(&calls, func(view lifecycleReadView) {
		require.Equal(t, c.body.token, view.token)
		require.Equal(t, c.hash, view.cebHash)
	})))
	require.Equal(t, 1, calls)
	require.Len(t, n.boundary.outputs, outputs+1)
	same("read " + string(c.body.token))
}

func claudeM04Refused(t *testing.T, n *sp238SNode, token, hash []byte, sentinel error, same func(string), label string) {
	t.Helper()
	calls := 0
	outputs := len(n.boundary.outputs)
	err := n.boundary.Execute(func() (*vmcommon.VMOutput, error) {
		return n.reader.withCurrent(n.context, token, 1, hash, sp238SOk(&calls, nil))
	})
	claudeM04Exact(t, err, sentinel, label)
	require.Zero(t, calls, label)
	require.Len(t, n.boundary.outputs, outputs, label)
	same(label)
}

// The lifecycle reader of an execution shard node: the same constructions,
// with both tokens members, Active and SETUP on the node.
func TestQualClaudeSP235M04MismatchedBodyOnTheLifecycleReader(t *testing.T) {
	shape := claudeM04Shape(t)
	a, b := claudeM04Pair(t, shape)
	require.Equal(t, sp238SCEB(t, "preserve-and-close", qualContainmentAddress).raw, a.raw, "A is the world's own CEB")

	t.Run("correctly-keyed", func(t *testing.T) {
		n := claudeM04Node(t, a)
		claudeM04Replica(t, n, b)
		b.install(t, n.gate, -1)
		_, err := n.store.Commit()
		require.NoError(t, err)
		same := claudeM04Snapshot(t, n.store, claudeM04Keys(a))
		claudeM04Reads(t, n, a, same)
		claudeM04Reads(t, n, b, same)
		claudeM04Refused(t, n, b.body.token, a.hash, errCurrentLocalDependency, same, "B presented with A's hash")
		claudeM04Refused(t, n, a.body.token, b.hash, errCurrentLocalDependency, same, "A presented with B's hash")
		claudeM04Reads(t, n, a, same)
		claudeM04Reads(t, n, b, same)
	})

	for _, tc := range claudeM04Cases(t, a, b, shape) {
		t.Run(tc.name, func(t *testing.T) {
			var n *sp238SNode
			if bytes.Equal(tc.owner.body.token, a.body.token) {
				n = claudeM04Node(t, a)
			} else {
				// B is the node's correctly keyed token; A's replica is
				// present except its CEB.
				n = claudeM04Node(t, b)
			}
			claudeM04Replica(t, n, tc.victim)
			claudeM04InstallMismatch(t, n.store, n.gate, tc.victim, tc.body)
			same := claudeM04Snapshot(t, n.store, claudeM04Keys(tc.owner))
			claudeM04Reads(t, n, tc.owner, same)
			claudeM04Refused(t, n, tc.victim.body.token, tc.body.hash, errCurrentLocalDependency, same, "refused hash")
			claudeM04Refused(t, n, tc.victim.body.token, tc.victim.hash, errCurrentLocalDependency, same, "own hash")
			claudeM04Reads(t, n, tc.owner, same)
		})
	}
}

package drwa

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// sp238SSealedOps brings the operations world to the point where the
// metachain has written SETUP_SEALED and emitted the three seal calls: the
// readiness phase opened, produced by the three shards and credited, the
// seal run. It returns the readiness calls and the seal calls.
func sp238SSealedOps(t *testing.T) (o *sp238SOps, ready, seals []vmcommon.OutputTransfer) {
	t.Helper()
	o = sp238SOpsNew(t)
	w, token, issuer := o.m, o.i.token, o.i.ctx.issuer
	require.NoError(t, o.ops.SetAdminStateVerifier(o.admin))
	// As the factory installs it (drwaSetup.go): the seal reads it (DEFECTS 54).
	require.NoError(t, o.ops.SetOpenEffects(o.effects))
	transfers := w.open("SETUP_READY_ACK")
	o.commit()
	binding := sp238SReady(t, w.ceb)
	ackKey, stateKey := sp238SItemKey(convergenceAckPrefix, binding), sp238SItemKey(setupReadinessStatePrefix, binding)
	for id := uint32(0); id < 3; id++ {
		s := w.shard(id, 9, func(s *sp238SSetupShard) { s.deliver(s.setup(false).Function(), transfers[id]) })
		require.NoError(t, w.present("SETUP_READY_ACK", s, ackKey, [][]byte{s.evidence(t, stateKey)}))
		o.commit()
	}
	output, err := o.run(o.ops.Seal, issuer, [][]byte{token, o.frame(o.signed("SETUP_SEALED"))}, 1000)
	require.NoError(t, err)
	o.commit()
	return o, transfers, sp232Transfers(output)
}

// The metachain credits a shard in the seal's phase only when it is shown the
// records the shard committed when it sealed and they are what the CEB the
// metachain holds allows that shard to hold. The open's two state sources
// then read that phase: they refuse until every shard is credited in the
// seal's phase of exactly this token, CEB epoch and CEB hash.
func TestQualSP238SSealIsCreditedOnlyOverTheShardsAttestedState(t *testing.T) {
	o, ready, seals := sp238SSealedOps(t)
	w, token := o.m, o.i.token
	sealed := sp238SBinding(w.ceb, "SETUP_SEALED", "SETUP_SEALED", "SETUP", w.ceb.commitment(t))
	ackKey, stateKey := sp238SItemKey(convergenceAckPrefix, sealed), w.sealStateKey()
	tr, err := w.origin.transition(token, "SETUP_SEALED")
	require.NoError(t, err)
	origin := w.ceb.body.supplyOriginShard
	other := (origin + 1) % 3
	supplyKey := sp238SOuterKey(supplyStatePrefix, string(token))
	preserve := string(w.ceb.body.closurePlan) == "preserve-and-close"

	// A shard as the product seals it: readiness, then the seal through the
	// shard's seal owner with its setup owner as source.
	sealedShard := func(id uint32, nonce uint64, before func(s *sp238SSetupShard)) *sp238SSetupShard {
		return w.shard(id, nonce, func(s *sp238SSetupShard) {
			s.deliver(s.setup(false).Function(), ready[id])
			if before != nil {
				before(s)
			}
			s.deliver(s.sealOwner(s.setup(false)).Function(), seals[id])
		})
	}
	sources := func() (error, error) {
		return w.origin.VerifyOpenSupplyState(token, 1, w.ceb.hash), w.origin.VerifyOpenPositionTracking(token, 1, w.ceb.hash)
	}
	refusing := func(label string) {
		supply, positions := sources()
		require.ErrorIs(t, supply, ErrSetupOrigin, label)
		require.ErrorIs(t, positions, ErrSetupOrigin, label)
	}
	refusing("no shard credited in the seal's phase")

	first := sealedShard(origin, 13, nil)
	supply, positions := w.sealRecords(first)
	require.NotEmpty(t, supply, "the origin shard holds the SupplyState")
	require.Equal(t, preserve, len(positions) != 0)
	evidence := first.evidence(t, stateKey)
	changed := append([]byte(nil), supply...)
	changed[len(changed)-1] ^= 1
	for label, extra := range map[string][][]byte{
		"the form before the change: nothing carried":    nil,
		"the item's evidence without the records":        {evidence},
		"the item's evidence and one record":             {evidence, supply},
		"four values":                                    {evidence, supply, positions, nil},
		"no evidence of the item":                        {nil, supply, positions},
		"the acknowledgement's evidence as the item's":   {first.evidence(t, ackKey), supply, positions},
		"another supply record than the shard holds":     {evidence, changed, positions},
		"none for the supply record the shard committed": {evidence, nil, positions},
		"the two records exchanged":                      {evidence, positions, supply},
	} {
		w.refused(label, func() error { return f1ProfileSetupPresentation(w, "SETUP_SEALED", first, ackKey, extra) })
	}
	require.Zero(t, w.credited(tr))

	// A shard that committed, as its state, records the CEB does not allow it
	// (only a defective shard check could: the item is planted here). The
	// records reproduce the item; the metachain's own rules refuse them.
	shardID := func(id uint32) []byte { return binary.BigEndian.AppendUint32(nil, id) }
	planted := func(id uint32, nonce uint64, supply, positions []byte) *sp238SSetupShard {
		return w.shard(id, nonce, func(s *sp238SSetupShard) {
			s.deliver(s.setup(false).Function(), ready[id])
			s.deliver(s.sealOwner(s.setup(false)).Function(), seals[id])
			sp238Plant(t, s.node.store, stateKey, sp226Hash(qualRecordFrame(sealed, shardID(id), sp238SHashOrNone(supply), sp238SHashOrNone(positions))))
		})
	}
	foreign := planted(other, 15, supply, nil)
	w.refused("a shard that is not the supply origin commits a SupplyState", func() error {
		return f1ProfileSetupPresentation(w, "SETUP_SEALED", foreign, ackKey, [][]byte{foreign.evidence(t, stateKey), supply, nil})
	})
	absent := planted(origin, 16, nil, positions)
	w.refused("the supply-origin shard commits no SupplyState", func() error {
		return f1ProfileSetupPresentation(w, "SETUP_SEALED", absent, ackKey, [][]byte{absent.evidence(t, stateKey), nil, positions})
	})
	// (The record changed above differs only in its next supply nonce: a
	// valid record of this CEB, refused there because the shard did not
	// commit it. Here the record names another origin address than the CEB.)
	require.Equal(t, 1, bytes.Count(supply, w.ceb.body.supplyOrigin), "the origin is in the record once")
	elsewhere := append([]byte(nil), w.ceb.body.supplyOrigin...)
	elsewhere[len(elsewhere)-1] ^= 1
	unbound := bytes.Replace(supply, w.ceb.body.supplyOrigin, elsewhere, 1)
	moved := planted(origin, 17, unbound, positions)
	w.refused("the supply-origin shard commits a record of another origin address than the CEB's", func() error {
		return f1ProfileSetupPresentation(w, "SETUP_SEALED", moved, ackKey, [][]byte{moved.evidence(t, stateKey), unbound, positions})
	})
	contrary := sp238SPositionRecord(w.ceb)
	if preserve {
		contrary = nil
	}
	_, otherPositions := w.sealRecords(sealedShard(other, 18, nil))
	require.Equal(t, preserve, len(otherPositions) != 0)
	against := planted(other, 19, nil, contrary)
	w.refused("a PositionTrackingState against the closure plan", func() error {
		return f1ProfileSetupPresentation(w, "SETUP_SEALED", against, ackKey, [][]byte{against.evidence(t, stateKey), nil, contrary})
	})
	require.Zero(t, w.credited(tr))

	// The item of another seal instance (as an earlier CEB epoch's seal
	// leaves it under the token's one key) does not serve this one.
	earlier := sp238SBinding(w.ceb, "SETUP_SEALED", "SETUP_SEALED", "SETUP", sp226Hash([]byte("another dependency hash")))
	leftover := w.shard(origin, 20, func(s *sp238SSetupShard) {
		s.deliver(s.setup(false).Function(), ready[origin])
		s.deliver(s.sealOwner(s.setup(false)).Function(), seals[origin])
		sp238Plant(t, s.node.store, stateKey, sp226Hash(qualRecordFrame(earlier, shardID(origin), sp238SHashOrNone(supply), sp238SHashOrNone(positions))))
	})
	w.refused("the item of another seal instance", func() error {
		return f1ProfileSetupPresentation(w, "SETUP_SEALED", leftover, ackKey, [][]byte{leftover.evidence(t, stateKey), supply, positions})
	})

	// A SupplyState that is not the initial one but valid, as an initial
	// mint in SETUP would leave it. PLANTED before the seal: no installed
	// operation produces it. The shard attests it and is credited.
	var nonceRoot []byte
	if core.ESDTType(w.ceb.body.tokenType) != core.Fungible {
		nonceRoot = sp226Hash([]byte("a nonce supply root"))
	}
	issued := qualRecordFrame([]byte{0, 0, 0, 1}, token, binary.BigEndian.AppendUint32(nil, w.ceb.body.tokenType), w.ceb.body.supplyOrigin,
		shardID(origin), []byte{5}, []byte{3}, nonceRoot, []byte{0, 0, 0, 0, 0, 0, 0, 2})
	for id := uint32(0); id < 3; id++ {
		var before func(s *sp238SSetupShard)
		if id == origin {
			before = func(s *sp238SSetupShard) { s.node.put(supplyKey, issued) }
		}
		s := sealedShard(id, 21+uint64(id), before)
		if id == origin {
			held, _ := w.sealRecords(s)
			require.Equal(t, issued, held)
		}
		refusing("a shard not yet credited")
		require.NoError(t, f1ProfileSetupPresentation(w, "SETUP_SEALED", s, ackKey, w.sealExtra(s)), "shard %d", id)
		o.commit()
		require.Equal(t, int(id)+1, w.credited(tr))
		// The shard's entry binds the item: H(frame(H(ack), item)).
		held, tracked := w.sealRecords(s)
		item := sp226Hash(qualRecordFrame(sealed, shardID(id), sp238SHashOrNone(held), sp238SHashOrNone(tracked)))
		_, progress, e := w.records.observe(tr)
		require.NoError(t, e)
		require.Equal(t, sp226Hash(qualRecordFrame(sp226Hash(qualRecordFrame(sealed, shardID(id), s.origin)), item)), progress.acks[id])
		// The same presentation again changes nothing.
		root, _ := w.state()
		require.NoError(t, f1ProfileSetupPresentation(w, "SETUP_SEALED", s, ackKey, w.sealExtra(s)))
		again, _ := w.state()
		require.Equal(t, root, again)
	}

	// Every shard credited: both sources answer, for exactly this instance.
	// These are seal readbacks, not authenticated first-issuance provenance.
	for _, reader := range []struct {
		name string
		read func([]byte, uint64, []byte) error
	}{
		{"supply", w.origin.VerifyOpenSupplyState},
		{"positions", w.origin.VerifyOpenPositionTracking},
	} {
		t.Run(reader.name, func(t *testing.T) {
			accepted := func(t *testing.T) {
				t.Helper()
				dep2C9StateUnchanged(t, w.meta.store, func() {
					require.NoError(t, reader.read(token, 1, w.ceb.hash))
				})
			}
			for _, tc := range []struct {
				name  string
				token []byte
				epoch uint64
				hash  []byte
			}{
				{"another CEB epoch", token, 2, w.ceb.hash},
				{"another CEB hash", token, 1, sp226Hash([]byte("another CEB"))},
				{"another token", []byte("OTHER-abcdef"), 1, w.ceb.hash},
			} {
				t.Run(tc.name, func(t *testing.T) {
					accepted(t)
					dep2C9StateUnchanged(t, w.meta.store, func() {
						require.ErrorIs(t, reader.read(tc.token, tc.epoch, tc.hash), ErrSetupOrigin)
					})
					accepted(t)
				})
			}
		})
	}
}

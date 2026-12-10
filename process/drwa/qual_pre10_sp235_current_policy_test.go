package drwa

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/require"
)

// The accepted M04 fixture is synthetic: one identifier, three native nonces,
// one current CEB and dependency set. This extends its local consumer checks;
// it is not actual programme, legal or provider admission.
func TestQualPre10SP235NativeCurrentPolicyReadback(t *testing.T) {
	for _, family := range sp235Families {
		t.Run(family.String(), func(t *testing.T) {
			w := sp235Open(t, family)
			current := w.reader.current.current
			quantity := uint64(4)
			if uniqueNonceFamily(family) {
				quantity = 1
			}
			for nonce := uint64(1); nonce <= 3; nonce++ {
				out := w.applied(w.create([]byte{byte(quantity)}))
				require.Equal(t, [][]byte{sp235Nonce(nonce)}, out.ReturnData)
			}
			pointer := qualRecordFrame(binary.BigEndian.AppendUint64(nil, 1), w.setup.hash)
			assertCurrent := func() {
				t.Helper()
				root, err := w.db.RootHash()
				require.NoError(t, err)
				root = bytes.Clone(root)
				journal := w.db.JournalLen()
				view, err := current.resolve(w.token, 1, w.setup.hash)
				require.NoError(t, err)
				require.Equal(t, w.token, view.token)
				require.EqualValues(t, 1, view.epoch)
				require.Equal(t, w.setup.hash, view.hash)
				require.Equal(t, pointer, view.pointer)
				require.Equal(t, w.setup.h.body, view.body)
				require.Equal(t, w.setup.h.refs, view.references)
				require.Equal(t, append([]byte(currentLocalPointerPrefix), qualRecordFrame(w.token)...), view.keys[0])
				require.Equal(t, append([]byte(currentLocalBodyPrefix), qualRecordFrame(w.token, binary.BigEndian.AppendUint64(nil, 1))...), view.keys[1])
				after, err := w.db.RootHash()
				require.NoError(t, err)
				require.Equal(t, root, after)
				require.Equal(t, journal, w.db.JournalLen())
				require.NoError(t, current.revalidate(view))
				after, err = w.db.RootHash()
				require.NoError(t, err)
				require.Equal(t, root, after)
				require.Equal(t, journal, w.db.JournalLen())
			}
			for nonce := uint64(1); nonce <= 3; nonce++ {
				assertCurrent()
				require.EqualValues(t, quantity, w.leaf(nonce).live.Uint64())
				require.EqualValues(t, quantity, w.position(nonce, w.origin))
				for _, stage := range []string{"current", "dependency"} {
					// The labelled native-owner fixture refuses current evidence;
					// the real reader and supply/position consumers must propagate it.
					w.setup.h.faults[stage] = errCurrentLocalDependency
					err := w.unchanged(stage, func() error { return w.supplyAt(w.burn(sp235Nonce(nonce), []byte{1})) })
					require.ErrorIs(t, err, errCurrentLocalDependency)
					err = w.unchanged(stage, func() error { return w.move(w.transferInput(w.holder(), sp235Leg{nonce, 1})) })
					require.ErrorIs(t, err, errCurrentLocalDependency)
					delete(w.setup.h.faults, stage)
					assertCurrent()
				}
				// Same previously refused native calls with the current CEB
				// restored. Reserve the third nonce for the burn control.
				if nonce == 3 {
					w.applied(w.burn(sp235Nonce(nonce), []byte{1}))
					require.EqualValues(t, 0, w.position(nonce, w.holder()))
					require.EqualValues(t, quantity-1, w.position(nonce, w.origin))
					require.EqualValues(t, quantity-1, w.leaf(nonce).live.Uint64())
				} else {
					require.NoError(t, w.move(w.transferInput(w.holder(), sp235Leg{nonce, 1})))
					w.refresh(t)
					require.EqualValues(t, 1, w.position(nonce, w.holder()))
					require.EqualValues(t, quantity-1, w.position(nonce, w.origin))
					require.EqualValues(t, quantity, w.leaf(nonce).live.Uint64())
				}
				assertCurrent()
			}
			record := w.recordsSupply(t)
			require.EqualValues(t, 3*quantity, record.accounting.cumulativeIssued.Uint64())
			require.EqualValues(t, 3*quantity-1, record.accounting.liveSupply.Uint64())
			require.EqualValues(t, 4, record.accounting.nextSupplyNonce)
			for nonce := uint64(1); nonce <= 3; nonce++ {
				want := quantity
				if nonce == 3 {
					want--
				}
				require.EqualValues(t, want, w.position(nonce, w.origin)+w.position(nonce, w.holder()))
			}
		})
	}
}

// The current CEB owner itself has no nonce-qualified coordinate. Keep the
// reviewed plain-identifier policy, use the existing negative forms, and
// establish read-only refusal before the synthetic authority is consulted.
func TestQualPre10SP235M04CurrentOwnerIdentifierOnly(t *testing.T) {
	for _, family := range qualSP235NonceFamilies {
		t.Run(family.name, func(t *testing.T) {
			f := qualCurrentLocalNew(t)
			codec := qualRootLeafCodec(t)
			for nonce := uint64(1); nonce <= 3; nonce++ {
				key, err := codec.nonceKey(f.token, family.family, nonce)
				require.NoError(t, err)
				decoded, err := codec.decodeNonceKey(key, f.token, family.family)
				require.NoError(t, err)
				require.Equal(t, nonce, decoded)
				// The numeric nonce can appear only in the numeric record key.
				root, err := f.store.RootHash()
				require.NoError(t, err)
				root = bytes.Clone(root)
				journal := f.store.JournalLen()
				qualified := append(bytes.Clone(f.token), sp235Nonce(nonce)...)
				calls := f.host.calls["current"]
				view, err := f.r.resolve(qualified, 7, f.hash)
				require.ErrorIs(t, err, errCurrentLocalDependency)
				require.Nil(t, view)
				require.Equal(t, calls, f.host.calls["current"])
				after, err := f.store.RootHash()
				require.NoError(t, err)
				require.Equal(t, root, after)
				require.Equal(t, journal, f.store.JournalLen())
				view, err = f.resolve()
				require.NoError(t, err)
				require.Equal(t, calls+1, f.host.calls["current"])
				require.Equal(t, f.token, view.token)
				require.EqualValues(t, 7, view.epoch)
				require.Equal(t, f.hash, view.hash)
				require.Equal(t, [][]byte{f.pointerKey, f.bodyKey}, view.keys[:2])
				require.Equal(t, f.host.refs, view.references)
				after, err = f.store.RootHash()
				require.NoError(t, err)
				require.Equal(t, root, after)
				require.Equal(t, journal, f.store.JournalLen())
			}
		})
	}
}

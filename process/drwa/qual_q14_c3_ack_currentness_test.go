package drwa

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
)

// Fixture-only C3 component control. The existing sealed-operations fixture
// provides synthetic authority inputs; it does not admit an installed OPEN
// owner. The actual shard owners write both items and the native presenter
// credits them. For each possible lagging target, both phases must refuse an
// incomplete application proof and a presentation with a stale execution
// coordinate, without changing the protected metachain state.
func TestQualQ14C3AllShardApplicationCurrentness(t *testing.T) {
	for missing := uint32(0); missing < 3; missing++ {
		t.Run(fmt.Sprintf("lagging_shard_%d", missing), func(t *testing.T) {
			o, readyCalls, sealCalls := sp238SSealedOps(t)
			w := o.m
			qCalls := w.open(setupQuiescencePhase)
			o.commit()

			shards := make([]*sp238SSetupShard, 3)
			for id := uint32(0); id < 3; id++ {
				shards[id] = w.shard(id, 13, func(s *sp238SSetupShard) {
					owner := s.setup(true)
					s.deliver(owner.Function(), readyCalls[id])
					s.deliver(s.sealOwner(owner).Function(), sealCalls[id])
					s.deliver(owner.Function(), qCalls[id])
				})
			}
			// An earlier execution of this same shard, from the existing
			// canonical fixture, supplies only the stale header coordinate.
			prior := w.shard(missing, 12, func(s *sp238SSetupShard) {
				s.deliver(s.setup(false).Function(), readyCalls[missing])
			})
			require.NotEqual(t, prior.origin, shards[missing].origin)

			for _, phase := range []string{"SETUP_SEALED", setupQuiescencePhase} {
				t.Run(phase, func(t *testing.T) {
					tr, err := w.origin.transition(w.token(), phase)
					require.NoError(t, err)
					_, binding, err := w.records.encode(tr)
					require.NoError(t, err)
					key := sp238SItemKey(convergenceAckPrefix, binding)
					extra := func(s *sp238SSetupShard) [][]byte {
						if phase == "SETUP_SEALED" {
							return w.sealExtra(s)
						}
						return [][]byte{s.evidence(t, sp238SItemKey(setupQuiescenceStatePrefix, binding))}
					}
					for id, shard := range shards {
						if uint32(id) != missing {
							require.NoError(t, w.present(phase, shard, key, extra(shard)))
							o.commit()
						}
					}

					require.Equal(t, 2, w.credited(tr))
					root, journal := w.state()
					root = bytes.Clone(root)
					held := bytes.Clone(o.lifecycle())
					proof, err := w.origin.setupApplicationProof(tr, false)
					require.ErrorIs(t, err, errSetupControlCompletion)
					require.Nil(t, proof)
					after, afterJournal := w.state()
					require.Equal(t, root, after)
					require.Equal(t, journal, afterJournal)
					require.Equal(t, held, o.lifecycle())

					shard := shards[missing]
					w.meta.block.hash, w.meta.block.header = shard.f.bHash, shard.f.w.Consumer
					evidence, attachments := shard.evidence(t, key), extra(shard)
					root, journal = w.state()
					root = bytes.Clone(root)
					err = w.presenter.Acknowledge(ConvergenceFamilySetup, phase, w.token(), missing, prior.origin, evidence, attachments)
					require.ErrorIs(t, err, ErrPhaseAcknowledgement)
					require.ErrorIs(t, err, errConvergence)
					after, afterJournal = w.state()
					require.Equal(t, root, after)
					require.Equal(t, journal, afterJournal)
					require.Equal(t, held, o.lifecycle())
					require.Equal(t, 2, w.credited(tr))

					// Same fixture and proof, with only the execution
					// coordinate restored to the actual current header.
					require.NoError(t, w.presenter.Acknowledge(ConvergenceFamilySetup, phase, w.token(), missing, shard.origin, evidence, attachments))
					require.Equal(t, 3, w.credited(tr))
					o.commit()
					root, journal = w.state()
					root = bytes.Clone(root)
					proof, err = w.origin.setupApplicationProof(tr, false)
					require.NoError(t, err)
					_, progress, err := w.records.observe(tr)
					require.NoError(t, err)
					require.NotEmpty(t, proof)
					require.Equal(t, progress.commitment, proof)
					after, afterJournal = w.state()
					require.Equal(t, root, after)
					require.Equal(t, journal, afterJournal)
					require.Equal(t, held, o.lifecycle())
				})
			}
		})
	}
}

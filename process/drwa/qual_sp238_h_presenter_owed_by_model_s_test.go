package drwa

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// Tests owed by Lane S's independent model of the phase acknowledgement
// (evidence/sp2_17_models_s_20261130/RESULT.md, items 7 and 8), on the
// presenter over the production convergence host; each refusal credits no
// shard and leaves the metachain's store as it was (sp238Presented.refused).

// Item 7 (Part A L5442: an acknowledgement is credited only from canonically
// final evidence): the shard's evidence is well formed - every header
// authentic, every proof valid - but the meta header that notarizes it has
// only ONE proofed descendant in the witness where finality needs two
// (process/track metaReconciliationEvidenceDepth): not final, refused. The
// same shard's evidence with the full chain is credited.
func TestQualSP238AnAcknowledgementFromNonFinalEvidenceIsRefused(t *testing.T) {
	p := sp238PresentedNew(t)
	a := p.shard(0, 40, nil)
	require.Len(t, a.f.metas, 3)
	a.f.metas = a.f.metas[:2]
	a.f.rechain(t)
	p.refused("one proofed descendant of the notarizing meta header", a, p.extra(a))

	full := p.shard(0, 40, nil)
	require.NoError(t, p.present(full, p.extra(full)), "the same shard with the full chain")
	require.Equal(t, 1, p.credited())
}

// Item 8 (Part A L5438-5440): an acknowledgement for a registered token whose
// phase record is absent is refused; nothing is created.
func TestQualSP238AnAcknowledgementWhosePhaseRecordIsAbsentIsRefused(t *testing.T) {
	p := sp238PresentedNew(t)
	key, _, err := p.records.encode(p.tr)
	require.NoError(t, err)
	a := p.shard(0, 40, nil)
	extra := p.extra(a)
	qualRecordPut(t, p.meta.store, key, nil)
	_, err = p.meta.store.Commit()
	require.NoError(t, err)
	root, journal := qualSP224State(t, p.meta.store)
	require.Error(t, p.present(a, extra), "no phase record")
	require.NoError(t, p.meta.store.RevertToSnapshot(journal))
	after, _ := qualSP224State(t, p.meta.store)
	require.Equal(t, root, after, "nothing created")
	require.Empty(t, qualRegistryValue(t, p.meta.store, string(key)), "the phase record stays absent")
}

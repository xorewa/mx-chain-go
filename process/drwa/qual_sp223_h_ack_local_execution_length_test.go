package drwa

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
)

// SP2-23, the mutant H21 of this row's own host (DEFECTS item 35): in
// VerifyAck the length check of the acknowledgement's local-execution field
// (convergenceCanonicalHost.go, `len(fields[2]) != codec.hasher.Size()`).
//
// This test does NOT kill that mutant and is not offered as doing so: with
// the check removed every case below is still refused with the same error,
// by the statement that compares the field with the hash of the evidence's
// executed header - a hash is always of the hasher's size, so a field of
// another length never equals it; and the evidence decoding that then runs
// first refuses with the same error value. That is the equivalence argument,
// put to a second reader.
//
// What the test pins is the behaviour the two statements give together, so
// that a later change of EITHER (a comparison of a prefix, a truncating
// hasher) is caught: an acknowledgement whose local-execution field is the
// true hash cut short, extended, doubled or empty is refused, with the
// control's valid evidence and with evidence that does not decode, by the
// one error; the control with the exact field is accepted before and after.
func TestQualSP223AcknowledgementLocalExecutionOfAnotherLengthIsRefused(t *testing.T) {
	w := sp223New(t, sp223Ample())
	tr := w.transition(ConvergenceFamilyRoot, "ROOT_FENCE_ACK", 150, true)
	require.NoError(t, w.records.create(tr))
	binding := w.binding(tr)
	good := sp223Acknowledge(t, 1, 11, binding)
	w.enter(good)
	shardOne := []byte{0, 0, 0, 1}
	evidence := good.evidence(t, binding)
	size := w.host.args.Records.hasher.Size()
	require.Len(t, good.origin, size)
	accepted := func() {
		shard, err := w.host.VerifyAck(binding, qualRecordFrame(binding, shardOne, good.origin), evidence)
		require.NoError(t, err)
		require.Equal(t, uint32(1), shard)
	}
	accepted()
	for label, field := range map[string][]byte{
		"empty":                 nil,
		"one byte":              good.origin[:1],
		"one byte short":        good.origin[:size-1],
		"one byte more":         append(bytes.Clone(good.origin), 0),
		"the hash twice":        append(bytes.Clone(good.origin), good.origin...),
		"one byte more, a copy": append(bytes.Clone(good.origin), good.origin[0]),
	} {
		require.NotEqual(t, size, len(field), label)
		for evidenceLabel, carried := range map[string][]byte{"the control's evidence": evidence, "evidence that does not decode": []byte("no evidence"), "no evidence": nil} {
			shard, err := w.host.VerifyAck(binding, qualRecordFrame(binding, shardOne, field), carried)
			require.ErrorIs(t, err, errConvergence, "%s, %s", label, evidenceLabel)
			require.Zero(t, shard, "%s, %s", label, evidenceLabel)
		}
	}
	accepted()
}

package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The standing test of one fault class (DEFECTS items 42, 43, 44): a reader
// authenticates bytes on one decode and uses another decode of the same
// bytes. qualSweepDecodeRewrites runs any reader's test world once per decode
// call of the read and, on that call, has the reader's own marshaller - the
// one party that is handed every slice the reader decodes from, cloned or not
// - replace `from` by `to`, in place and at the same length, in every buffer
// it has been asked to decode so far.
//
// build makes a fresh world; it must install wrap(m) in place of every
// marshaller the reader under test decodes with, and return the read as a
// function giving the read's answer (anything comparable with
// assert.ObjectsAreEqual) and its error, with the patterns to rewrite.
//
// The property required at every position and for every pattern:
// the read fails, OR its answer is exactly the answer of the undisturbed
// read. A reader that uses a second decode of authenticated bytes gives a
// third outcome - an answer that differs - and fails here.
//
// A test that has a story in which the undisturbed read is REFUSED (the
// authenticated bytes say "no" and the rewrite says "yes") passes
// mustRefuse: then every position must be refused.
type qualDecodeRewrite struct {
	// Name and the patterns; From and To have the same length.
	Name     string
	From, To []byte
}

type qualDecodeRewriteWorld struct {
	Read     func() (interface{}, error)
	Rewrites []qualDecodeRewrite
}

func qualSweepDecodeRewrites(t *testing.T, label string, mustRefuse bool,
	build func(t *testing.T, wrap func(marshal.Marshalizer) marshal.Marshalizer) qualDecodeRewriteWorld) {
	t.Helper()
	fresh := func() (qualDecodeRewriteWorld, *qualSP222RewritingMarshaller) {
		m := &qualSP222RewritingMarshaller{}
		world := build(t, func(inner marshal.Marshalizer) marshal.Marshalizer {
			if m.Marshalizer == nil {
				m.Marshalizer = inner
			}
			return m
		})
		require.NotNil(t, m.Marshalizer, "%s: the world installed the sweep's marshaller", label)
		return world, m
	}
	world, counting := fresh()
	counting.armed, counting.from = true, []byte("never present in any buffer of this read")
	control, controlErr := world.Read()
	total := counting.calls
	require.Greater(t, total, 0, "%s: the read decodes through the sweep's marshaller", label)
	if mustRefuse {
		require.Error(t, controlErr, "%s: the undisturbed read is refused", label)
	} else {
		require.NoError(t, controlErr, "%s: the undisturbed read succeeds", label)
	}
	require.NotEmpty(t, world.Rewrites, label)
	for index := range world.Rewrites {
		refused, same, rewrote := 0, 0, 0
		var differentAt []int
		name := world.Rewrites[index].Name
		for at := 1; at <= total; at++ {
			w, m := fresh()
			rewrite := w.Rewrites[index]
			require.Len(t, rewrite.To, len(rewrite.From), "%s, %s: a rewrite keeps the length", label, name)
			require.False(t, bytes.Equal(rewrite.From, rewrite.To), "%s, %s", label, name)
			m.from, m.to, m.at, m.armed = rewrite.From, rewrite.To, at, true
			answer, err := w.Read()
			rewrote += m.rewrites
			switch {
			case err != nil:
				refused++
			case !mustRefuse && assert.ObjectsAreEqual(control, answer):
				same++
			default:
				differentAt = append(differentAt, at)
			}
		}
		t.Logf("DECODE_REWRITE_SWEEP %s, %s: %d decode calls: %d refused, %d the undisturbed answer, %d ANOTHER ANSWER (positions %v); %d buffers rewritten in all",
			label, name, total, refused, same, len(differentAt), differentAt, rewrote)
		assert.NotZero(t, rewrote, "%s, %s: the pattern was found in a decoded buffer at least once", label, name)
		assert.Empty(t, differentAt, "%s, %s: an answer that the authenticated bytes do not give", label, name)
	}
}

// qualRewriteOfFirstByte is the pattern "these bytes with their first byte
// inverted".
func qualRewriteOfFirstByte(name string, from []byte) qualDecodeRewrite {
	to := bytes.Clone(from)
	to[0] ^= 0xff
	return qualDecodeRewrite{Name: name, From: bytes.Clone(from), To: to}
}

// The readers of the canonical-result family under the standing sweep, each
// on its own existing fixture, with two patterns each: the origin result's
// root in the carrying header, and the origin's hash (which the carrying
// header's result and the metachain's shard data both name).
func TestQualDRWADecodeRewriteSweepOfTheCanonicalReaders(t *testing.T) {
	qualSweepDecodeRewrites(t, "shard-to-shard SCR observation", false,
		func(t *testing.T, wrap func(marshal.Marshalizer) marshal.Marshalizer) qualDecodeRewriteWorld {
			f := newQualNativeCarrierFixture(t)
			origin := bytes.Clone(f.items[0].candidate.origin)
			root, err := f.reader.accounts.executionRoot(f.producer, f.w.Account)
			require.NoError(t, err)
			limit := f.carrierLimit()
			f.reader.accounts.args.Marshaller = wrap(f.reader.accounts.args.Marshaller)
			f.r.codec.marshaller = wrap(f.r.codec.marshaller)
			return qualDecodeRewriteWorld{
				Read: func() (interface{}, error) {
					return f.r.readNativeSCRObservation(f.reader, f.bHash, f.consumer, f.producer, origin, f.w, f.miniBlockRaw, f.scrRaw, limit)
				},
				Rewrites: []qualDecodeRewrite{qualRewriteOfFirstByte("the origin result's root", root), qualRewriteOfFirstByte("the origin's hash", origin)},
			}
		})
	qualSweepDecodeRewrites(t, "origin references", false,
		func(t *testing.T, wrap func(marshal.Marshalizer) marshal.Marshalizer) qualDecodeRewriteWorld {
			f, expected := newQualOriginReferencesFixture(t)
			origin := bytes.Clone(f.items[0].candidate.origin)
			root, err := f.reader.accounts.executionRoot(f.producer, f.w.Account)
			require.NoError(t, err)
			f.reader.accounts.args.Marshaller = wrap(f.reader.accounts.args.Marshaller)
			f.r.codec.marshaller = wrap(f.r.codec.marshaller)
			return qualDecodeRewriteWorld{
				Read: func() (interface{}, error) {
					value, refs, readErr := readQualOriginReferences(f, f.limit-f.budget)
					return []interface{}{value, refs}, readErr
				},
				Rewrites: []qualDecodeRewrite{qualRewriteOfFirstByte("the origin result's root", root), qualRewriteOfFirstByte("the origin's hash", origin),
					qualRewriteOfFirstByte("the first reference's hash", expected[0].GetHash())},
			}
		})
	qualSweepDecodeRewrites(t, "metachain SCR observation", false,
		func(t *testing.T, wrap func(marshal.Marshalizer) marshal.Marshalizer) qualDecodeRewriteWorld {
			f, previous, original, mbRaw, scrRaw, limit := qualNativeMetaSCRFixture(t, nil)
			origin := f.hash(f.w.Account.ExecutedHeader)
			root, err := f.reader.accounts.executionRoot(f.producer, f.w.Account)
			require.NoError(t, err)
			f.reader.accounts.args.Marshaller = wrap(f.reader.accounts.args.Marshaller)
			return qualDecodeRewriteWorld{
				Read: func() (interface{}, error) {
					return qualReadNativeMetaSCR(f, previous, original, mbRaw, scrRaw, f.w, limit)
				},
				Rewrites: []qualDecodeRewrite{qualRewriteOfFirstByte("the origin result's root", root), qualRewriteOfFirstByte("the origin's hash", origin)},
			}
		})
	qualSweepDecodeRewrites(t, "bootstrap intent", false,
		func(t *testing.T, wrap func(marshal.Marshalizer) marshal.Marshalizer) qualDecodeRewriteWorld {
			_, body, _, _ := qualRecordBody()
			f, records, intentID := qualBootstrapIntentOutcomeFixture(t, qualRecordFrame(body, []byte("OPEN"), nil))
			origin := f.hash(f.w.Account.ExecutedHeader)
			root, err := f.reader.accounts.executionRoot(f.producer, f.w.Account)
			require.NoError(t, err)
			f.reader.accounts.args.Marshaller = wrap(f.reader.accounts.args.Marshaller)
			records.marshaller = wrap(records.marshaller)
			return qualDecodeRewriteWorld{
				Read: func() (interface{}, error) {
					return qualReadBootstrapIntent(f, records, intentID, f.w)
				},
				Rewrites: []qualDecodeRewrite{qualRewriteOfFirstByte("the origin result's root", root), qualRewriteOfFirstByte("the origin's hash", origin)},
			}
		})
}

package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

// Amendment 1 P-1/P-2 (entry 254 R2, SYNTHETIC bound): the profile link's
// key and value bytes on the real codec, pinned; a separate kind and its own
// version byte, never readable as the decision record or the reverse.
func TestQualClaudeR1ProfileLinkMeasuredSize(t *testing.T) {
	codec, err := newHolderRecordCodec(sp238SCodec(t, qualContainmentStore(t)), holderSyntheticFieldBytes)
	require.NoError(t, err)
	p := bytes.Repeat([]byte{0x41}, 32)
	key, err := codec.holderProfileBindingKey(p)
	require.NoError(t, err)
	b := nativeHolderSuccessBinding{commitment: bytes.Repeat([]byte{0x42}, 32), version: 1, origin: bytes.Repeat([]byte{0x43}, 32),
		originNonce: ^uint64(0), originHeaderTimeMs: ^uint64(0), shard: ^uint32(0),
		worksetDigest: bytes.Repeat([]byte{0x44}, 32), associationDigest: bytes.Repeat([]byte{0x45}, 32)}
	value, err := codec.encodeHolderProfileLink(b)
	require.NoError(t, err)
	t.Logf("MEASURED holderProfileBinding key=%d value=%d", len(key), len(value))
	require.Len(t, key, holderProfileBindingKeyBytes)
	require.Len(t, value, holderProfileBindingValueBytes)
	require.True(t, bytes.HasPrefix(key, []byte(pendingFinalPrefix+holderProfileBindingKind+"@")))
	decoded, err := codec.decodeHolderProfileLink(value)
	require.NoError(t, err)
	require.Equal(t, b, decoded)
	// No cross-kind lookup: distinct keys for the same commitment, and each
	// decoder refuses the other kind's value.
	decisionKey, err := codec.holderBindingKey(p)
	require.NoError(t, err)
	require.NotEqual(t, decisionKey, key)
	require.False(t, bytes.HasPrefix(decisionKey, []byte(pendingFinalPrefix+holderProfileBindingKind+"@")))
	require.False(t, bytes.HasPrefix(key, []byte(pendingFinalPrefix+holderBindingKind+"@")))
	decisionValue, err := codec.encodeHolderBinding(b)
	require.NoError(t, err)
	_, err = codec.decodeHolderProfileLink(decisionValue)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	_, err = codec.decodeHolderBinding(value)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	// The profile version is always 1.
	b.version = 2
	_, err = codec.encodeHolderProfileLink(b)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
}

type claudeProfileLinkWorld struct {
	c                                    *claudeHolderWorld
	pk, dk, profile, decision, origin    []byte
	linkKey, decisionKey, associationKey []byte
	link, decisionRecord, association    []byte
}

// newClaudeProfileLinkWorld stages and completes a founding original (profile
// and first decision) in the open origin block, without promoting it.
func newClaudeProfileLinkWorld(t *testing.T) (*claudeProfileLinkWorld, *HeaderTimeContext) {
	c := newClaudeHolderWorld(t, 0, true)
	req, view, ctx := c.prepare(HolderEligibilityDecision, c.w.holder)
	draft, err := c.stageAndComplete(req, claudeHolderSyntheticOriginal(c), func(uint64) error { return nil })
	require.NoError(t, err)
	x := &claudeProfileLinkWorld{c: c, dk: bytes.Clone(view.Key)}
	x.pk, err = c.codec.profileKey(req.Holder)
	require.NoError(t, err)
	profileRaw, decisionRaw := c.retain(x.pk), c.retain(view.Key)
	c.success.read = NativeHolderSuccessRead{DecisionEnvelope: bytes.Clone(decisionRaw), Association: bytes.Clone(draft.value)}
	x.profile, x.decision = c.a.codec.hasher.Compute(string(profileRaw)), c.a.codec.hasher.Compute(string(decisionRaw))
	require.Equal(t, x.profile, draft.profile)
	fields, err := c.codec.fields(profileRaw, 5)
	require.NoError(t, err)
	x.origin = fields[4]
	x.linkKey, err = c.codec.holderProfileBindingKey(x.profile)
	require.NoError(t, err)
	x.decisionKey, err = c.codec.holderBindingKey(x.decision)
	require.NoError(t, err)
	x.associationKey, err = c.codec.holderSuccessKey(x.decision)
	require.NoError(t, err)
	records := &pendingFinalRecords{codec: c.a.codec}
	x.link, err = records.read(x.linkKey)
	require.NoError(t, err)
	x.decisionRecord, err = records.read(x.decisionKey)
	require.NoError(t, err)
	x.association, err = records.read(x.associationKey)
	require.NoError(t, err)
	return x, ctx
}

// P-2 write side: the founding original writes the link, bound to D, the
// same origin, workset prefix and association as D's record; the profile
// item immediately precedes the founding decision in the origin manifest.
func TestQualClaudeR1ProfileLinkWrittenByFoundingOriginal(t *testing.T) {
	x, ctx := newClaudeProfileLinkWorld(t)
	defer x.c.clock.End(ctx)
	require.Len(t, x.link, holderProfileBindingValueBytes)
	link, err := x.c.codec.decodeHolderProfileLink(x.link)
	require.NoError(t, err)
	decision, err := x.c.codec.decodeHolderBinding(x.decisionRecord)
	require.NoError(t, err)
	require.Equal(t, x.decision, link.commitment)
	require.EqualValues(t, 1, link.version)
	require.Equal(t, x.origin, link.origin)
	require.Equal(t, decision.worksetDigest, link.worksetDigest)
	require.Equal(t, decision.associationDigest, link.associationDigest)
	require.Equal(t, x.c.a.codec.hasher.Compute(string(x.association)), link.associationDigest)
	manifest, err := x.c.n.imp.records.originItems(x.origin)
	require.NoError(t, err)
	at, end := uniqueManifestIndex(manifest, x.profile), uniqueManifestIndex(manifest, x.decision)
	require.GreaterOrEqual(t, at, 0)
	require.Equal(t, at+1, end, "the profile item precedes the founding decision")
	workset, err := x.c.codec.holderWorksetDigest(manifest[:end+1])
	require.NoError(t, err)
	require.Equal(t, workset, link.worksetDigest)
}

// P-7, P-4 and W-1 at promotion: every link field, the decision record, the
// association and the origin locator are checked before the locators are
// cleared; each tamper is a deterministic refusal.
func TestQualClaudeR1ProfileLinkPromotionCheck(t *testing.T) {
	x, ctx := newClaudeProfileLinkWorld(t)
	defer x.c.clock.End(ctx)
	c, f := x.c, x.c.n.imp
	candidate := c.history.promotionsFor(t, c, x.pk)
	require.NoError(t, verifyHolderProfileLinkAtPromotion(f, c.codec, candidate, x.profile))
	put := func(key, value []byte) { qualRecordPut(t, c.n.store, key, value) }
	refused := func(name string) {
		t.Helper()
		e := verifyHolderProfileLinkAtPromotion(f, c.codec, candidate, x.profile)
		require.ErrorIs(t, e, ErrHolderDecisionAdmission, name)
		require.NotErrorIs(t, e, vm.ErrDRWAExecution, name)
	}
	link, err := c.codec.decodeHolderProfileLink(x.link)
	require.NoError(t, err)
	relink := func(change func(*nativeHolderSuccessBinding)) []byte {
		y := link
		change(&y)
		raw, e := c.codec.encodeBinding(holderProfileBindingVersion, holderProfileBindingValueBytes, y)
		require.NoError(t, e)
		return raw
	}
	decision, err := c.codec.decodeHolderBinding(x.decisionRecord)
	require.NoError(t, err)
	redecide := func(change func(*nativeHolderSuccessBinding)) []byte {
		y := decision
		change(&y)
		raw, e := c.codec.encodeHolderBinding(y)
		require.NoError(t, e)
		return raw
	}
	for _, tc := range []struct {
		name       string
		key, value []byte
	}{
		{"link-missing", x.linkKey, nil},
		{"link-malformed", x.linkKey, x.link[:len(x.link)-1]},
		{"link-under-decision-version", x.linkKey, x.decisionRecord},
		{"link-profile-version", x.linkKey, relink(func(y *nativeHolderSuccessBinding) { y.version = 2 })},
		{"link-origin", x.linkKey, relink(func(y *nativeHolderSuccessBinding) { y.origin = bytes.Repeat([]byte{9}, 32) })},
		{"link-shard", x.linkKey, relink(func(y *nativeHolderSuccessBinding) { y.shard++ })},
		{"link-workset", x.linkKey, relink(func(y *nativeHolderSuccessBinding) { y.worksetDigest = bytes.Repeat([]byte{9}, 32) })},
		{"link-association", x.linkKey, relink(func(y *nativeHolderSuccessBinding) { y.associationDigest = bytes.Repeat([]byte{9}, 32) })},
		{"link-other-decision", x.linkKey, relink(func(y *nativeHolderSuccessBinding) { y.commitment = bytes.Repeat([]byte{9}, 32) })},
		{"decision-record-missing", x.decisionKey, nil},
		{"decision-record-origin", x.decisionKey, redecide(func(y *nativeHolderSuccessBinding) { y.origin = bytes.Repeat([]byte{9}, 32) })},
		{"decision-record-workset", x.decisionKey, redecide(func(y *nativeHolderSuccessBinding) { y.worksetDigest = bytes.Repeat([]byte{9}, 32) })},
		{"decision-record-association", x.decisionKey, redecide(func(y *nativeHolderSuccessBinding) { y.associationDigest = bytes.Repeat([]byte{9}, 32) })},
		{"association-changed", x.associationKey, append(bytes.Clone(x.association[:len(x.association)-1]), x.association[len(x.association)-1]^1)},
	} {
		before := map[string][]byte{string(x.linkKey): x.link, string(x.decisionKey): x.decisionRecord, string(x.associationKey): x.association}[string(tc.key)]
		put(tc.key, tc.value)
		refused(tc.name)
		put(tc.key, before)
	}
	// An association naming another profile, with the link and D's record
	// rewritten to bind it consistently: only association.profile = P
	// refuses (P-3 step 5).
	other, err := c.codec.decodeHolderSuccess(x.association)
	require.NoError(t, err)
	other.profile = bytes.Repeat([]byte{7}, 32)
	otherAssociation, err := c.codec.encodeHolderSuccess(other)
	require.NoError(t, err)
	digest := c.a.codec.hasher.Compute(string(otherAssociation))
	put(x.associationKey, otherAssociation)
	put(x.linkKey, relink(func(y *nativeHolderSuccessBinding) { y.associationDigest = digest }))
	put(x.decisionKey, redecide(func(y *nativeHolderSuccessBinding) { y.associationDigest = digest }))
	refused("association-names-another-profile")
	put(x.associationKey, x.association)
	put(x.linkKey, x.link)
	put(x.decisionKey, x.decisionRecord)
	// A candidate profile version other than the link's (always 1).
	second := candidate
	second.version = 2
	e := verifyHolderProfileLinkAtPromotion(f, c.codec, second, x.profile)
	require.ErrorIs(t, e, ErrHolderDecisionAdmission)
	require.NotErrorIs(t, e, vm.ErrDRWAExecution)
	// W-1: a manifest naming the profile twice selects no prefix. Code
	// proof as well: decodeOriginItems refuses any duplicated member.
	originKey, err := f.records.key("origin", x.origin)
	require.NoError(t, err)
	manifestRaw, err := f.records.read(originKey)
	require.NoError(t, err)
	manifest, err := f.records.originItems(x.origin)
	require.NoError(t, err)
	doubled, err := c.a.codec.frame(append(append([][]byte{}, manifest...), x.profile)...)
	require.NoError(t, err)
	put(originKey, doubled)
	refused("manifest-duplicate-profile")
	require.ErrorIs(t, verifyHolderBindingAtPromotion(f, c.codec, c.history.promotionsFor(t, c, x.dk), x.decision),
		ErrHolderDecisionAdmission)
	put(originKey, manifestRaw)
	require.NoError(t, verifyHolderProfileLinkAtPromotion(f, c.codec, candidate, x.profile))
}

// R-7/G-4 for profiles and P-3/P-5: the current profile read uses committed
// current state only (every retained-history answer failing; only the
// selected root opened); a missing trie node is node-local; missing or
// mismatching link, decision record or association in a later block's
// committed state is deterministic.
func TestQualClaudeR1ProfileCurrentRead(t *testing.T) {
	c := newClaudeHolderWorld(t, 0, true)
	req, _, _, _, ctx := c.firstFinal(HolderEligibilityDecision)
	defer c.clock.End(ctx)
	c.success.readErr, c.success.originErr = errClaudeHolderRollback, errClaudeHolderRollback
	spy := &claudeR1RootSpy{AccountsAdapter: c.n.imp.holderPrior.codec.state.accounts}
	c.n.imp.holderPrior.codec.state.accounts = spy
	defer func() { c.n.imp.holderPrior.codec.state.accounts = spy.AccountsAdapter }()
	pk, err := c.codec.profileKey(req.Holder)
	require.NoError(t, err)
	raw, digest, err := c.n.imp.Final(pk)
	require.NoError(t, err)
	fields, err := c.codec.fields(raw, 5)
	require.NoError(t, err)
	_, err = c.n.imp.currentHolderProfileSuccess(ctx, pk, raw, digest)
	require.NoError(t, err)
	state, err := c.writer.profile.owner().(*holderNativeClassOwner).CurrentHolderFinalProfile(ctx, req.Holder)
	require.NoError(t, err)
	require.Equal(t, digest, state.commitment)
	require.NotEmpty(t, spy.opened)
	for _, root := range spy.opened {
		require.Equal(t, c.history.root, root)
		require.NotEqual(t, fields[4], root)
	}
	spy.fail = bytes.Clone(c.history.root)
	_, err = c.n.imp.currentHolderProfileSuccess(ctx, pk, raw, digest)
	require.True(t, nodeLocalFault(err), "%v", err)
	spy.fail = nil
}

func TestQualClaudeR1ProfileCurrentReadFailsClosed(t *testing.T) {
	for _, name := range []string{"control", "link-missing", "link-malformed", "decision-record-missing", "association-changed", "link-other-origin"} {
		t.Run(name, func(t *testing.T) {
			c := newClaudeHolderWorld(t, 0, true)
			req, view, _, b, ctx := c.firstFinal(HolderEligibilityDecision)
			pk, err := c.codec.profileKey(req.Holder)
			require.NoError(t, err)
			_, p, err := c.n.imp.Final(pk)
			require.NoError(t, err)
			_, d, err := c.n.imp.Final(view.Key)
			require.NoError(t, err)
			c.clock.End(ctx)
			c.n.commit(b)
			records := &pendingFinalRecords{codec: c.a.codec}
			linkKey, _ := c.codec.holderProfileBindingKey(p)
			decisionKey, _ := c.codec.holderBindingKey(d)
			associationKey, _ := c.codec.holderSuccessKey(d)
			link, err := records.read(linkKey)
			require.NoError(t, err)
			require.NotEmpty(t, link)
			association, err := records.read(associationKey)
			require.NoError(t, err)
			var key, value []byte
			switch name {
			case "link-missing":
				key = linkKey
			case "link-malformed":
				key, value = linkKey, link[:len(link)-1]
			case "decision-record-missing":
				key = decisionKey
			case "association-changed":
				key, value = associationKey, append(bytes.Clone(association[:len(association)-1]), association[len(association)-1]^1)
			case "link-other-origin":
				y, e := c.codec.decodeHolderProfileLink(link)
				require.NoError(t, e)
				y.origin = bytes.Repeat([]byte{9}, 32)
				value, e = c.codec.encodeHolderProfileLink(y)
				require.NoError(t, e)
				key = linkKey
			}
			if key != nil {
				qualRecordPut(t, c.n.store, key, value)
				_, err = c.n.store.Commit()
				require.NoError(t, err)
			}
			c.header = c.n.next(false)
			ctx = c.open(c.header)
			defer c.clock.End(ctx)
			_, err = c.writer.profile.owner().(*holderNativeClassOwner).CurrentHolderFinalProfile(ctx, req.Holder)
			if key == nil {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, ErrHolderDecisionAdmission)
			require.False(t, nodeLocalFault(err), "deterministic: %v", err)
		})
	}
}

// P-7 through the real import: a committed origin whose profile link does
// not bind the workset is not promoted (neither the profile nor its decision).
func TestQualClaudeR1ProfileLinkTamperedBlocksPromotion(t *testing.T) {
	for _, tamper := range []bool{false, true} {
		x, ctx := newClaudeProfileLinkWorld(t)
		c := x.c
		if tamper {
			link, err := c.codec.decodeHolderProfileLink(x.link)
			require.NoError(t, err)
			link.worksetDigest = bytes.Repeat([]byte{9}, 32)
			raw, err := c.codec.encodeHolderProfileLink(link)
			require.NoError(t, err)
			qualRecordPut(t, c.n.store, x.linkKey, raw)
		}
		h := c.promoting(ctx)
		err := c.begin(h)
		final, _, e := c.n.imp.Final(x.pk)
		require.NoError(t, e)
		if !tamper {
			require.NoError(t, err)
			require.NotEmpty(t, final)
			continue
		}
		require.Error(t, err)
		require.Empty(t, final, "not promoted")
	}
}

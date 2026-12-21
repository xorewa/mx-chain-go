package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// R1 admission A-2 (entry 254 R2, SYNTHETIC bound): the revision-3 record's
// key and value bytes, measured on the real native codec (sp238SCodec over a
// real containment store, holderSyntheticFieldBytes) and pinned. Re-runnable:
// go test ./process/drwa -run TestQualClaudeR1HolderBindingMeasuredSize -v
func TestQualClaudeR1HolderBindingMeasuredSize(t *testing.T) {
	native := sp238SCodec(t, qualContainmentStore(t))
	codec, err := newHolderRecordCodec(native, holderSyntheticFieldBytes)
	require.NoError(t, err)
	commitment := bytes.Repeat([]byte{0x31}, 32)
	key, err := codec.holderBindingKey(commitment)
	require.NoError(t, err)
	b := nativeHolderSuccessBinding{commitment: commitment, version: ^uint64(0), origin: bytes.Repeat([]byte{0x32}, 32),
		originNonce: ^uint64(0), originHeaderTimeMs: ^uint64(0), shard: ^uint32(0),
		worksetDigest: bytes.Repeat([]byte{0x33}, 32), associationDigest: bytes.Repeat([]byte{0x34}, 32)}
	value, err := codec.encodeHolderBinding(b)
	require.NoError(t, err)
	t.Logf("MEASURED holderBinding key=%d value=%d", len(key), len(value))
	require.Len(t, key, holderBindingKeyBytes)
	require.Len(t, value, holderBindingValueBytes)
	// The same width for the smallest field values (fixed-width encodings).
	b.version, b.originNonce, b.originHeaderTimeMs, b.shard = 1, 0, 0, 0
	small, err := codec.encodeHolderBinding(b)
	require.NoError(t, err)
	require.Len(t, small, holderBindingValueBytes)
	// Exact round trip; the key is the decision-commitment frame only.
	decoded, err := codec.decodeHolderBinding(small)
	require.NoError(t, err)
	require.Equal(t, b, decoded)
	prefix := []byte(pendingFinalPrefix + holderBindingKind + "@")
	require.True(t, bytes.HasPrefix(key, prefix))
	fields, err := codec.fields(key[len(prefix):], 1)
	require.NoError(t, err)
	require.Equal(t, [][]byte{commitment}, fields)
	// Distinct from the revision-2 association key of the same commitment.
	association, err := codec.holderSuccessKey(commitment)
	require.NoError(t, err)
	require.NotEqual(t, association, key)
}

func TestQualClaudeR1HolderBindingRefusesMalformed(t *testing.T) {
	native := sp238SCodec(t, qualContainmentStore(t))
	codec, err := newHolderRecordCodec(native, holderSyntheticFieldBytes)
	require.NoError(t, err)
	good := nativeHolderSuccessBinding{commitment: bytes.Repeat([]byte{1}, 32), version: 1, origin: bytes.Repeat([]byte{2}, 32),
		worksetDigest: bytes.Repeat([]byte{3}, 32), associationDigest: bytes.Repeat([]byte{4}, 32)}
	raw, err := codec.encodeHolderBinding(good)
	require.NoError(t, err)
	for name, change := range map[string]func(*nativeHolderSuccessBinding){
		"short-commitment":  func(b *nativeHolderSuccessBinding) { b.commitment = b.commitment[:31] },
		"zero-version":      func(b *nativeHolderSuccessBinding) { b.version = 0 },
		"short-origin":      func(b *nativeHolderSuccessBinding) { b.origin = nil },
		"short-workset":     func(b *nativeHolderSuccessBinding) { b.worksetDigest = b.worksetDigest[:1] },
		"short-association": func(b *nativeHolderSuccessBinding) { b.associationDigest = nil },
	} {
		b := good
		change(&b)
		_, err = codec.encodeHolderBinding(b)
		require.ErrorIs(t, err, ErrHolderDecisionAdmission, name)
	}
	for name, bad := range map[string][]byte{
		"truncated": raw[:len(raw)-1],
		"extended":  append(bytes.Clone(raw), 0),
		"empty":     nil,
	} {
		_, err = codec.decodeHolderBinding(bad)
		require.ErrorIs(t, err, ErrHolderDecisionAdmission, name)
	}
	wrongVersion := bytes.Clone(raw)
	wrongVersion[2] = 2 // first field's payload byte (two wire bytes precede it)
	_, err = codec.decodeHolderBinding(wrongVersion)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	_, err = codec.holderWorksetDigest(nil)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	_, err = codec.holderWorksetDigest([][]byte{bytes.Repeat([]byte{1}, 31)})
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	one, err := codec.holderWorksetDigest([][]byte{bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)})
	require.NoError(t, err)
	swapped, err := codec.holderWorksetDigest([][]byte{bytes.Repeat([]byte{2}, 32), bytes.Repeat([]byte{1}, 32)})
	require.NoError(t, err)
	require.NotEqual(t, one, swapped, "the manifest order is bound")
}

// R1 admission §2 / A-5 write side: the actual native original writes the
// revision-3 record once, after the revision-2 association, in the same
// original journal; it binds the decision commitment, version, origin,
// origin nonce and header time, shard, the origin manifest prefix up to
// this decision and H(association). A second write of the same key refuses.
func TestQualClaudeR1HolderBindingWrittenByOriginal(t *testing.T) {
	o := newClaudeHolderOriginalWorld(t)
	req, view, ctx := o.prepare(HolderEligibilityDecision, o.w.holder)
	defer o.clock.End(ctx)
	o.consumer.finish = func(_ *vmcommon.VMOutput, complete func() error) error { return complete() }
	rc, err := o.process(o.transaction(req, 0))
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, rc)
	decision := o.pending(view.Key)
	commitment := o.a.codec.hasher.Compute(string(decision))
	successKey, err := o.codec.holderSuccessKey(commitment)
	require.NoError(t, err)
	association, err := o.n.imp.records.read(successKey)
	require.NoError(t, err)
	key, err := o.codec.holderBindingKey(commitment)
	require.NoError(t, err)
	raw, err := o.n.imp.records.read(key)
	require.NoError(t, err)
	require.Len(t, raw, holderBindingValueBytes)
	b, err := o.codec.decodeHolderBinding(raw)
	require.NoError(t, err)
	fields, err := o.codec.fields(decision, 5)
	require.NoError(t, err)
	origin := fields[4]
	require.Equal(t, commitment, b.commitment)
	require.Equal(t, uint64(1), b.version)
	require.Equal(t, origin, b.origin)
	require.Equal(t, o.header.GetNonce(), b.originNonce)
	require.NotZero(t, b.originHeaderTimeMs)
	require.Equal(t, o.a.args.Coordinator.SelfId(), b.shard)
	require.Equal(t, o.a.codec.hasher.Compute(string(association)), b.associationDigest)
	manifest, err := o.n.imp.records.originItems(origin)
	require.NoError(t, err)
	end := -1
	for i, item := range manifest {
		if bytes.Equal(item, commitment) {
			end = i
		}
	}
	require.GreaterOrEqual(t, end, 0)
	workset, err := o.codec.holderWorksetDigest(manifest[:end+1])
	require.NoError(t, err)
	require.Equal(t, workset, b.worksetDigest)
}

// R1 admission A-1: the revision-3 record's bytes are in the same resource
// quote as the revision-2 association, so the original execution gas covers
// them. A labelled SYNTHETIC price makes the binding bytes cost more than the
// original's remaining gas: the original is refused publicly before any
// write, while the same price without the binding bytes would fit.
func TestQualClaudeR1HolderBindingGasQuoted(t *testing.T) {
	for _, tc := range []struct {
		name    string
		binding uint64 // synthetic gas per binding byte
		link    uint64 // synthetic gas per profile-link byte beyond the decision record
		ok      bool
	}{
		{name: "revision-2-and-3-covered", binding: 0, ok: true},
		{name: "revision-2-covered-revision-3-not", binding: 1000, ok: false},
		{name: "decision-record-covered-profile-link-not", link: 1000, ok: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := newClaudeHolderOriginalWorld(t)
			req, view, ctx := o.prepare(HolderEligibilityDecision, o.w.holder)
			defer o.clock.End(ctx)
			var seen holderNativeResourceQuote
			o.originalResources.priced = func(q holderNativeResourceQuote) uint64 {
				seen = q
				linkBytes := q.bindingKeyBytes + q.bindingValueBytes - holderBindingKeyBytes - holderBindingValueBytes
				return 11 + uint64(q.associationKeyBytes+q.associationValueBytes) +
					tc.binding*uint64(q.bindingKeyBytes+q.bindingValueBytes) + tc.link*uint64(linkBytes)
			}
			o.consumer.finish = func(_ *vmcommon.VMOutput, complete func() error) error { return complete() }
			root, journal := qualSP224State(t, o.n.store)
			rc, err := o.process(o.transaction(req, 0))
			// A founding original quotes both records (amendment 1, P-6).
			require.Equal(t, holderBindingKeyBytes+holderProfileBindingKeyBytes, seen.bindingKeyBytes)
			require.Equal(t, holderBindingValueBytes+holderProfileBindingValueBytes, seen.bindingValueBytes)
			if tc.ok {
				require.NoError(t, err)
				require.Equal(t, vmcommon.Ok, rc)
				return
			}
			require.NotEqual(t, vmcommon.Ok, rc)
			if err != nil {
				require.NotErrorIs(t, err, vm.ErrDRWAExecution)
			}
			after, at := qualSP224State(t, o.n.store)
			require.Equal(t, root, after)
			require.Equal(t, journal, at)
			pk, e := o.n.imp.records.key("pending", view.Key)
			require.NoError(t, e)
			raw, e := o.n.imp.records.read(pk)
			require.NoError(t, e)
			require.Empty(t, raw, "no write")
		})
	}
}

// R1 admission A-3 and A-5. At promotion the record must bind exactly the
// promoted head, the current revision-2 association and the workset prefix
// recomputed from the origin locators still in current state; a missing,
// tampered or mismatching record or locator is a deterministic refusal.
// After the real promotion clears the locators the record is untouched.
func TestQualClaudeR1HolderBindingPromotionCheck(t *testing.T) {
	c := newClaudeHolderWorld(t, 0, true)
	req, view, ctx := c.prepare(HolderEligibilityDecision, c.w.holder)
	draft, err := c.stageAndComplete(req, claudeHolderSyntheticOriginal(c), func(uint64) error { return nil })
	require.NoError(t, err)
	pk, err := c.codec.profileKey(req.Holder)
	require.NoError(t, err)
	c.retain(pk)
	decision := c.retain(view.Key)
	c.success.read = NativeHolderSuccessRead{DecisionEnvelope: bytes.Clone(decision), Association: bytes.Clone(draft.value)}
	commitment := c.a.codec.hasher.Compute(string(decision))
	fields, err := c.codec.fields(decision, 5)
	require.NoError(t, err)
	candidate := c.history.promotionsFor(t, c, view.Key)
	require.Equal(t, fields[4], candidate.origin)
	f := c.n.imp
	put := func(key, value []byte) { qualRecordPut(t, c.n.store, key, value) }
	require.NoError(t, verifyHolderBindingAtPromotion(f, c.codec, candidate, commitment))

	bindingKey, err := c.codec.holderBindingKey(commitment)
	require.NoError(t, err)
	binding, err := f.records.read(bindingKey)
	require.NoError(t, err)
	originKey, err := f.records.key("origin", candidate.origin)
	require.NoError(t, err)
	manifestRaw, err := f.records.read(originKey)
	require.NoError(t, err)
	manifest, err := f.records.originItems(candidate.origin)
	require.NoError(t, err)
	associationKey, err := c.codec.holderSuccessKey(commitment)
	require.NoError(t, err)
	b, err := c.codec.decodeHolderBinding(binding)
	require.NoError(t, err)
	refused := func(name string) {
		t.Helper()
		e := verifyHolderBindingAtPromotion(f, c.codec, candidate, commitment)
		require.ErrorIs(t, e, ErrHolderDecisionAdmission, name)
		require.NotErrorIs(t, e, vm.ErrDRWAExecution, name)
	}
	rewrite := func(change func(*nativeHolderSuccessBinding)) []byte {
		x := b
		change(&x)
		raw, e := c.codec.encodeHolderBinding(x)
		require.NoError(t, e)
		return raw
	}
	for name, value := range map[string][]byte{
		"record-missing":      nil,
		"record-workset":      rewrite(func(x *nativeHolderSuccessBinding) { x.worksetDigest = bytes.Repeat([]byte{9}, 32) }),
		"record-association":  rewrite(func(x *nativeHolderSuccessBinding) { x.associationDigest = bytes.Repeat([]byte{9}, 32) }),
		"record-version":      rewrite(func(x *nativeHolderSuccessBinding) { x.version++ }),
		"record-origin":       rewrite(func(x *nativeHolderSuccessBinding) { x.origin = bytes.Repeat([]byte{9}, 32) }),
		"record-shard":        rewrite(func(x *nativeHolderSuccessBinding) { x.shard++ }),
		"record-other-commit": rewrite(func(x *nativeHolderSuccessBinding) { x.commitment = bytes.Repeat([]byte{9}, 32) }),
	} {
		put(bindingKey, value)
		refused(name)
		put(bindingKey, binding)
	}
	// A tampered origin locator: the manifest prefix no longer matches.
	other := bytes.Repeat([]byte{0x5a}, 32)
	tampered, err := c.a.codec.frame(append([][]byte{other}, manifest...)...)
	require.NoError(t, err)
	put(originKey, tampered)
	refused("locator-prefix-tampered")
	put(originKey, manifestRaw)
	// The decision missing from the locator.
	without, err := c.a.codec.frame(other)
	require.NoError(t, err)
	put(originKey, without)
	refused("locator-without-decision")
	put(originKey, manifestRaw)
	// A changed revision-2 association.
	association, err := f.records.read(associationKey)
	require.NoError(t, err)
	put(associationKey, append(bytes.Clone(association[:len(association)-1]), association[len(association)-1]^1))
	refused("association-changed")
	put(associationKey, association)
	require.NoError(t, verifyHolderBindingAtPromotion(f, c.codec, candidate, commitment))

	// A-5: the real promotion clears the pending/work/item/origin locators
	// and never the revision-2 or revision-3 records.
	_, ctx = c.promote(ctx)
	defer c.clock.End(ctx)
	cleared, err := f.records.read(originKey)
	require.NoError(t, err)
	require.Empty(t, cleared, "promotion cleared the origin locator")
	after, err := f.records.read(bindingKey)
	require.NoError(t, err)
	require.Equal(t, binding, after)
	kept, err := f.records.read(associationKey)
	require.NoError(t, err)
	require.Equal(t, association, kept)
	// Amendment 1 P-7: nor the profile link.
	linkKey, err := c.codec.holderProfileBindingKey(draft.profile)
	require.NoError(t, err)
	link, err := f.records.read(linkKey)
	require.NoError(t, err)
	require.Len(t, link, holderProfileBindingValueBytes)
}

// A-3 through the real import: a committed origin whose revision-3 record
// does not bind the workset is not promoted.
func TestQualClaudeR1HolderBindingTamperedRecordBlocksPromotion(t *testing.T) {
	for _, tamper := range []bool{false, true} {
		c := newClaudeHolderWorld(t, 0, true)
		req, view, ctx := c.prepare(HolderEligibilityDecision, c.w.holder)
		draft, err := c.stageAndComplete(req, claudeHolderSyntheticOriginal(c), func(uint64) error { return nil })
		require.NoError(t, err)
		pk, err := c.codec.profileKey(req.Holder)
		require.NoError(t, err)
		c.retain(pk)
		decision := c.retain(view.Key)
		c.success.read = NativeHolderSuccessRead{DecisionEnvelope: bytes.Clone(decision), Association: bytes.Clone(draft.value)}
		if tamper {
			key, e := c.codec.holderBindingKey(c.a.codec.hasher.Compute(string(decision)))
			require.NoError(t, e)
			raw, e := c.n.imp.records.read(key)
			require.NoError(t, e)
			b, e := c.codec.decodeHolderBinding(raw)
			require.NoError(t, e)
			b.worksetDigest = bytes.Repeat([]byte{9}, 32)
			raw, e = c.codec.encodeHolderBinding(b)
			require.NoError(t, e)
			qualRecordPut(t, c.n.store, key, raw)
		}
		h := c.promoting(ctx)
		err = c.begin(h)
		final, _, e := c.n.imp.Final(view.Key)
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

// claudeR1RootSpy records every root this node's detached native reader
// opens; an optional root fails with a store error (SYNTHETIC test only).
type claudeR1RootSpy struct {
	state.AccountsAdapter
	opened [][]byte
	fail   []byte
	during func()
}

func (s *claudeR1RootSpy) GetTrie(root []byte) (common.Trie, error) {
	s.opened = append(s.opened, bytes.Clone(root))
	if s.during != nil {
		during := s.during
		s.during = nil
		during()
	}
	if s.fail != nil && bytes.Equal(root, s.fail) {
		// Positive store evidence: the trie node is missing on this node.
		return nil, core.NewGetNodeFromDBErrWithKey(root, errClaudePlaneTrieUnavailable, "labelled synthetic store")
	}
	return s.AccountsAdapter.GetTrie(root)
}

// R1 admission §3 and A-4 (R-7, G-4): the current-final read of a native
// decision head uses committed current state only. With every retained
// history answer failing it still reads the head; a store spy shows the
// only root opened is the selected parent (current committed) root, never
// the origin root. Missing or mismatching records refuse deterministically;
// a store fault on the current root is node-local.
func TestQualClaudeR1HolderCurrentRead(t *testing.T) {
	c := newClaudeHolderWorld(t, 0, true)
	_, view, _, _, ctx := c.firstFinal(HolderEligibilityDecision)
	defer c.clock.End(ctx)
	raw, digest, err := c.n.imp.Final(view.Key)
	require.NoError(t, err)
	fields, err := c.codec.fields(raw, 5)
	require.NoError(t, err)
	origin := fields[4]
	// Every retained-history answer fails.
	c.success.readErr, c.success.originErr = errClaudeHolderRollback, errClaudeHolderRollback
	c.history.first[string(view.Key)] = false
	spy := &claudeR1RootSpy{AccountsAdapter: c.n.imp.holderPrior.codec.state.accounts}
	c.n.imp.holderPrior.codec.state.accounts = spy
	defer func() { c.n.imp.holderPrior.codec.state.accounts = spy.AccountsAdapter }()
	state, err := c.writer.decision.CurrentHolderFinalState(ctx, view)
	require.NoError(t, err)
	require.Equal(t, digest, state.commitment)
	require.Equal(t, origin, state.origin)
	require.NotEmpty(t, spy.opened)
	for _, root := range spy.opened {
		require.Equal(t, c.history.root, root, "only the selected current root is opened")
		require.NotEqual(t, origin, root)
	}

	// The selected parent replaced while the record is read: the native
	// prior recheck after the read refuses.
	require.NoError(t, func() error {
		_, e := c.n.imp.currentHolderDecisionSuccess(ctx, view.Key, raw, digest)
		return e
	}())
	parentRoot := bytes.Clone(c.history.root)
	spy.during = func() { c.selectParent(sp226Hash([]byte("labelled synthetic other root"))) }
	_, err = c.n.imp.currentHolderDecisionSuccess(ctx, view.Key, raw, digest)
	require.Error(t, err)
	spy.during = nil
	c.selectParent(parentRoot)
	// A store fault on the current committed root: node-local.
	spy.fail = bytes.Clone(c.history.root)
	_, err = c.writer.decision.CurrentHolderFinalState(ctx, view)
	require.True(t, nodeLocalFault(err), "a missing trie node of the current root is node-local: %v", err)
	spy.fail = nil
	_, err = c.writer.decision.CurrentHolderFinalState(ctx, view)
	require.NoError(t, err)
}

// A-4 fail closed in a later block: the committed current state the block
// begins on lacks or changes the record or the association. Each refusal is
// deterministic (same committed state on every node), never node-local.
// A missing record is also the rule for a head that predates the record
// (transition option (i)).
func TestQualClaudeR1HolderCurrentReadFailsClosed(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(t *testing.T, c *claudeHolderWorld, binding, association []byte) (key, value []byte)
	}{
		{"control", nil},
		{"record-missing", func(t *testing.T, c *claudeHolderWorld, b, _ []byte) ([]byte, []byte) { return nil, nil }},
		{"record-malformed", func(t *testing.T, c *claudeHolderWorld, b, _ []byte) ([]byte, []byte) { return nil, b[:len(b)-1] }},
		{"record-other-association", func(t *testing.T, c *claudeHolderWorld, b, _ []byte) ([]byte, []byte) {
			x, e := c.codec.decodeHolderBinding(b)
			require.NoError(t, e)
			x.associationDigest = bytes.Repeat([]byte{9}, 32)
			raw, e := c.codec.encodeHolderBinding(x)
			require.NoError(t, e)
			return nil, raw
		}},
		{"record-other-version", func(t *testing.T, c *claudeHolderWorld, b, _ []byte) ([]byte, []byte) {
			x, e := c.codec.decodeHolderBinding(b)
			require.NoError(t, e)
			x.version++
			raw, e := c.codec.encodeHolderBinding(x)
			require.NoError(t, e)
			return nil, raw
		}},
		{"record-other-origin", func(t *testing.T, c *claudeHolderWorld, b, _ []byte) ([]byte, []byte) {
			x, e := c.codec.decodeHolderBinding(b)
			require.NoError(t, e)
			x.origin = bytes.Repeat([]byte{9}, 32)
			raw, e := c.codec.encodeHolderBinding(x)
			require.NoError(t, e)
			return nil, raw
		}},
		{"association-missing", func(t *testing.T, c *claudeHolderWorld, _, a []byte) ([]byte, []byte) {
			return []byte("association"), nil
		}},
		{"association-changed", func(t *testing.T, c *claudeHolderWorld, _, a []byte) ([]byte, []byte) {
			return []byte("association"), append(bytes.Clone(a[:len(a)-1]), a[len(a)-1]^1)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newClaudeHolderWorld(t, 0, true)
			_, view, _, b, ctx := c.firstFinal(HolderEligibilityDecision)
			_, digest, err := c.n.imp.Final(view.Key)
			require.NoError(t, err)
			c.clock.End(ctx)
			c.n.commit(b)
			if tc.change != nil {
				bindingKey, e := c.codec.holderBindingKey(digest)
				require.NoError(t, e)
				associationKey, e := c.codec.holderSuccessKey(digest)
				require.NoError(t, e)
				records := &pendingFinalRecords{codec: c.a.codec}
				binding, e := records.read(bindingKey)
				require.NoError(t, e)
				require.NotEmpty(t, binding)
				association, e := records.read(associationKey)
				require.NoError(t, e)
				which, value := tc.change(t, c, binding, association)
				key := bindingKey
				if which != nil {
					key = associationKey
				}
				qualRecordPut(t, c.n.store, key, value)
				_, e = c.n.store.Commit()
				require.NoError(t, e)
			}
			c.header = c.n.next(false)
			ctx = c.open(c.header)
			defer c.clock.End(ctx)
			_, err = c.writer.decision.CurrentHolderFinalState(ctx, view)
			if tc.change == nil {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, ErrHolderDecisionAdmission)
			require.False(t, nodeLocalFault(err), "deterministic: %v", err)
		})
	}
}

// Immutability (revision-2 rule applied to revision 3): a second write of
// the same record refuses deterministically before any write.
func TestQualClaudeR1HolderBindingSecondWriteRefused(t *testing.T) {
	c := newClaudeHolderWorld(t, 0, true)
	req, view, ctx := c.prepare(HolderEligibilityDecision, c.w.holder)
	defer c.clock.End(ctx)
	draft, err := c.stageAndComplete(req, claudeHolderSyntheticOriginal(c), func(uint64) error { return nil })
	require.NoError(t, err)
	decision := c.pending(view.Key)
	fields, err := c.codec.fields(decision, 5)
	require.NoError(t, err)
	manifest, err := c.n.imp.records.originItems(fields[4])
	require.NoError(t, err)
	end := -1
	for i, item := range manifest {
		if bytes.Equal(item, draft.commitment) {
			end = i
		}
	}
	require.GreaterOrEqual(t, end, 0)
	key, err := c.codec.holderBindingKey(draft.commitment)
	require.NoError(t, err)
	before, err := c.n.imp.records.read(key)
	require.NoError(t, err)
	require.NotEmpty(t, before)
	root, journal := qualSP224State(t, c.n.store)
	changed := *draft
	changed.version++
	err = writeHolderSuccessBinding(c.n.imp, c.a, &changed, fields[4], manifest[:end+1], draft.commitment)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	require.False(t, nodeLocalFault(err))
	after, at := qualSP224State(t, c.n.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, at)
	stored, err := c.n.imp.records.read(key)
	require.NoError(t, err)
	require.Equal(t, before, stored)
}

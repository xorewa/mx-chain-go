package drwa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-go/vm"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

type y09FailingHeaderTimeSource struct {
	HeaderTimeSource
	err error
}

func (s *y09FailingHeaderTimeSource) EvaluatedHeaderTimeContext() (*HeaderTimeContext, error) {
	return nil, s.err
}

func TestQualY09HolderBindingWriterRefusesInvalidOriginInputsBeforeWrite(t *testing.T) {
	c := newClaudeHolderWorld(t, 0, true)
	req, view, ctx := c.prepare(HolderEligibilityDecision, c.w.holder)
	defer c.clock.End(ctx)
	draft, err := c.stageAndComplete(req, claudeHolderSyntheticOriginal(c), func(uint64) error { return nil })
	require.NoError(t, err)
	decision := c.pending(view.Key)
	fields, err := c.codec.fields(decision, 5)
	require.NoError(t, err)
	origin := fields[4]
	manifest, err := c.n.imp.records.originItems(origin)
	require.NoError(t, err)
	end := uniqueManifestIndex(manifest, draft.commitment)
	require.GreaterOrEqual(t, end, 0)
	prefix := manifest[:end+1]
	root, journal := qualSP224State(t, c.n.store)
	assertUnchanged := func(err error) {
		t.Helper()
		require.ErrorIs(t, err, ErrHolderDecisionAdmission)
		after, at := qualSP224State(t, c.n.store)
		require.Equal(t, root, after)
		require.Equal(t, journal, at)
	}
	call := func(f *FinalityImport, a *HolderDecisionAdmission, d *holderNativeSuccessDraft, from []byte, items [][]byte, digest []byte) error {
		return writeHolderSuccessBinding(f, a, d, from, items, digest)
	}
	assertUnchanged(call(nil, c.a, draft, origin, prefix, draft.commitment))
	assertUnchanged(call(c.n.imp, nil, draft, origin, prefix, draft.commitment))
	assertUnchanged(call(c.n.imp, c.a, nil, origin, prefix, draft.commitment))
	assertUnchanged(call(c.n.imp, c.a, draft, origin, prefix, bytes.Repeat([]byte{0x7f}, 32)))
	assertUnchanged(call(c.n.imp, c.a, draft, origin, nil, draft.commitment))
	zeroVersion := *draft
	zeroVersion.version = 0
	assertUnchanged(call(c.n.imp, c.a, &zeroVersion, origin, prefix, draft.commitment))
	assertUnchanged(call(c.n.imp, c.a, draft, bytes.Repeat([]byte{0x6e}, 32), prefix, draft.commitment))

	savedSource := c.a.source
	c.a.source = nil
	assertUnchanged(call(c.n.imp, c.a, draft, origin, prefix, draft.commitment))
	c.a.source = savedSource
	c.source.nilAt = c.source.calls + 1
	assertUnchanged(call(c.n.imp, c.a, draft, origin, prefix, draft.commitment))
	c.source.nilAt = 0
	clockFailure := errors.New("evaluated context unavailable")
	c.a.source = &y09FailingHeaderTimeSource{HeaderTimeSource: savedSource, err: clockFailure}
	err = call(c.n.imp, c.a, draft, origin, prefix, draft.commitment)
	require.ErrorIs(t, err, clockFailure)
	after, at := qualSP224State(t, c.n.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, at)
	c.a.source = savedSource

	// The profile-prefix refusal occurs after the decision binding write.
	// Exercise it under the actual original rollback owner and prove that
	// neither the provisional binding nor a profile link survives.
	_, err = c.n.store.Commit()
	require.NoError(t, err)
	root, journal = qualSP224State(t, c.n.store)
	boundary, err := NewRollbackContainment(c.n.store)
	require.NoError(t, err)
	key, err := c.codec.holderBindingKey(draft.commitment)
	require.NoError(t, err)
	badProfile := *draft
	badProfile.profile = bytes.Repeat([]byte{0x93}, 32)
	err = boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		return nil, op.withWrite(boundary, c.n.store, func() error {
			qualRecordPut(t, c.n.store, key, nil)
			return call(c.n.imp, c.a, &badProfile, origin, prefix, draft.commitment)
		})
	})
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	after, at = qualSP224State(t, c.n.store)
	require.Equal(t, root, after)
	require.Equal(t, journal, at)
	for _, tc := range []struct {
		name      string
		getAt     int
		saveValue bool
	}{
		{"system account reload", 2, false},
		{"binding value write", 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			failure := vm.DRWALocalRecordFault(tc.name, errors.New("synthetic storage fault"))
			faults := &y09RecordFaultAccounts{AccountsAdapter: c.n.store, failGetAt: tc.getAt, getErr: failure}
			if tc.saveValue {
				faults.saveValueErr = failure
			}
			boundary, e := NewRollbackContainment(c.n.store)
			require.NoError(t, e)
			e = boundary.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
				return nil, op.withWrite(boundary, c.n.store, func() error {
					qualRecordPut(t, c.n.store, key, nil)
					admissionStore, recordsStore := c.a.codec.state.accounts, c.n.imp.records.codec.state.accounts
					c.a.codec.state.accounts, c.n.imp.records.codec.state.accounts = faults, faults
					defer func() {
						c.a.codec.state.accounts, c.n.imp.records.codec.state.accounts = admissionStore, recordsStore
					}()
					return call(c.n.imp, c.a, draft, origin, prefix, draft.commitment)
				})
			})
			require.ErrorIs(t, e, failure)
			after, at := qualSP224State(t, c.n.store)
			require.Equal(t, root, after)
			require.Equal(t, journal, at)
		})
	}
}

func TestQualY09HolderBindingKeyAndPromotionRefusals(t *testing.T) {
	x, ctx := newClaudeProfileLinkWorld(t)
	defer x.c.clock.End(ctx)
	c, f := x.c, x.c.n.imp
	_, err := (*holderRecordCodec)(nil).bindingKey(holderBindingKind, holderBindingKeyBytes, x.decision)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	_, err = c.codec.bindingKey(holderBindingKind, holderBindingKeyBytes, x.decision[:31])
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	_, err = c.codec.bindingKey(holderBindingKind, holderBindingKeyBytes-1, x.decision)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission, "a key with the wrong physical width is refused")

	_, err = readHolderBinding(nil, c.codec, x.decision)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	_, err = readHolderBinding(f.records, nil, x.decision)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	_, err = readHolderBinding(f.records, c.codec, x.decision[:31])
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	b, err := readHolderBinding(f.records, c.codec, x.decision)
	require.NoError(t, err)
	require.Equal(t, x.decision, b.commitment)

	profileCandidate := c.history.promotionsFor(t, c, x.pk)
	decisionCandidate := c.history.promotionsFor(t, c, x.dk)
	require.ErrorIs(t, verifyHolderBindingAtPromotion(nil, c.codec, decisionCandidate, x.decision), ErrHolderDecisionAdmission)
	require.ErrorIs(t, verifyHolderProfileLinkAtPromotion(nil, c.codec, profileCandidate, x.profile), ErrHolderDecisionAdmission)
	require.ErrorIs(t, verifyHolderProfileLinkAtPromotion(f, c.codec, profileCandidate, x.profile[:31]), ErrHolderDecisionAdmission)
	require.ErrorIs(t, verifyHolderProfileLinkAtPromotion(f, c.codec, profileCandidate, bytes.Repeat([]byte{0x91}, 32)), ErrHolderDecisionAdmission)

	store := f.records.codec.state.accounts
	storeFailure := vm.DRWALocalRecordFault("profile link store", errors.New("profile link store unavailable"))
	f.records.codec.state.accounts = &y09StartupAccounts{AccountsAdapter: store, err: storeFailure}
	require.ErrorIs(t, verifyHolderProfileLinkAtPromotion(f, c.codec, profileCandidate, x.profile), storeFailure)
	f.records.codec.state.accounts = store
	secondReadFailure := vm.DRWALocalRecordFault("profile association store", errors.New("association read unavailable"))
	f.records.codec.state.accounts = &y09RecordFaultAccounts{AccountsAdapter: store, failGetAt: 2, getErr: secondReadFailure}
	require.ErrorIs(t, verifyHolderProfileLinkAtPromotion(f, c.codec, profileCandidate, x.profile), secondReadFailure)
	f.records.codec.state.accounts = store

	originKey, err := f.records.key("origin", x.origin)
	require.NoError(t, err)
	originalManifest, err := f.records.read(originKey)
	require.NoError(t, err)
	items, err := f.records.originItems(x.origin)
	require.NoError(t, err)
	other := bytes.Repeat([]byte{0x96}, 32)
	at := uniqueManifestIndex(items, x.profile)
	require.GreaterOrEqual(t, at, 0)
	between := append(append([][]byte{}, items[:at+1]...), other)
	between = append(between, items[at+1:]...)
	raw, err := c.a.codec.frame(between...)
	require.NoError(t, err)
	qualRecordPut(t, c.n.store, originKey, raw)
	require.ErrorIs(t, verifyHolderProfileLinkAtPromotion(f, c.codec, profileCandidate, x.profile), ErrHolderDecisionAdmission,
		"the profile must immediately precede its decision")
	// A newly prepended member preserves adjacency but changes the digest.
	withPredecessor := append([][]byte{other}, items...)
	raw, err = c.a.codec.frame(withPredecessor...)
	require.NoError(t, err)
	qualRecordPut(t, c.n.store, originKey, raw)
	require.ErrorIs(t, verifyHolderProfileLinkAtPromotion(f, c.codec, profileCandidate, x.profile), ErrHolderDecisionAdmission,
		"the saved workset digest binds every preceding member")
	qualRecordPut(t, c.n.store, originKey, originalManifest)
	require.NoError(t, verifyHolderProfileLinkAtPromotion(f, c.codec, profileCandidate, x.profile))

	manifest := [][]byte{x.profile, x.decision}
	require.Equal(t, 0, uniqueManifestIndex(manifest, x.profile))
	require.Equal(t, -1, uniqueManifestIndex(manifest, bytes.Repeat([]byte{0x92}, 32)))
	require.Equal(t, -1, uniqueManifestIndex(append(manifest, x.profile), x.profile))
}

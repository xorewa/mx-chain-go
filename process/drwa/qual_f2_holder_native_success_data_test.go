package drwa

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/mock"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever/blockchain"
	"github.com/stretchr/testify/require"
)

// SP2-22/23 NativeHolderRetainedAssociationDataSource root-selection
// component premise. Only the fixed native parent and separately committed
// inert origin-data root may be read. The storage reader itself is the real
// original importer method; no accepted history/certificate is provided.
type r41RetainedAssociationDataScope struct {
	FinalityEvidenceSource
	reader                              NativeHolderSuccessDataReader
	header                              *HeaderTimeContext
	parent, parentRoot, originRoot, key []byte
	head                                NativeHolderCanonicalHead
	limit                               int
	reads                               int
	unavailable, dataUnavailable        bool
}

func (s *r41RetainedAssociationDataScope) ReadNativeRetainedHolderAssociationData(header *HeaderTimeContext,
	key []byte, head NativeHolderCanonicalHead, parent, root []byte) (NativeHolderSuccessRead, error) {
	if s.unavailable || header != s.header || !bytes.Equal(parent, s.parent) ||
		!bytes.Equal(root, s.parentRoot) || !bytes.Equal(key, s.key) ||
		!bytes.Equal(head.Version, s.head.Version) || !bytes.Equal(head.Commitment, s.head.Commitment) ||
		!bytes.Equal(head.Origin, s.head.Origin) {
		return NativeHolderSuccessRead{}, errF2PriorUnavailable
	}
	s.reads++
	origin := s.originRoot
	if s.dataUnavailable {
		origin = s.parentRoot // the current final root has compacted locators
	}
	read, _, err := s.reader(origin, key, head, s.limit)
	return read, err
}

var _ NativeHolderRetainedAssociationDataSource = (*r41RetainedAssociationDataScope)(nil)

// Actual native trie and original physical grammar, with the existing inert
// H12 vector body. This is a storage observation only, never a genuine original
// success, certificate, admitted authority, or selected finality proof.
func TestQualF2HolderSuccessHistoricalOriginData(t *testing.T) {
	n := newSP222Node(t, 1, true)
	args := n.imp.args
	args.Activation = func(uint32, uint64) error { return nil }
	gate, err := NewLocalDependencyGate(ArgsLocalDependencyGate{Accounts: n.store, Marshaller: args.Marshaller, Hasher: args.Hasher, RecordBytes: 4096})
	require.NoError(t, err)
	require.NoError(t, gate.InstallCEBDecoder())
	admission, err := NewHolderDecisionAdmission(ArgsHolderDecisionAdmission{Accounts: n.store, Marshaller: args.Marshaller, Hasher: args.Hasher,
		Coordinator: sp238SCoordinator(t, 1), RecordBytes: 4096, Dependencies: gate, Setup: &SetupShard{}})
	require.NoError(t, err)
	writer, err := NewHolderNativeWriter(admission)
	require.NoError(t, err)
	args.Classes = writer.FinalityClasses()
	args.HolderPriorChain, err = blockchain.NewBlockChain(&mock.AppStatusHandlerStub{})
	require.NoError(t, err)
	_, flags := qualHeaderTimeOwnerAndFlags(t)
	flags.IsFlagEnabledInEpochCalled = func(flag core.EnableEpochFlag, _ uint32) bool { return flag == common.SupernovaFlag }
	args.HolderPriorFlags, args.RecipientProofTrieDepth, args.RecipientEvidenceBytes = flags, 5, 1<<16
	owner, err := NewFinalityImport(args)
	require.NoError(t, err)
	data := owner.NativeHolderSuccessData(args.Source)
	require.NotNil(t, data)
	require.Nil(t, owner.NativeHolderSuccessData(newSP222Node(t, 1, true).imp.args.Source))
	// A failed detached DATA read must return no association and leave the
	// live journal and root unchanged immediately, before any fixture repair.
	assertDataRefused := func(root, key []byte, head NativeHolderCanonicalHead, budget int, label string) {
		t.Helper()
		before, journal := qualSP224State(t, n.store)
		before = bytes.Clone(before)
		result, _, readErr := data(root, key, head, budget)
		require.ErrorIs(t, readErr, ErrHolderDecisionAdmission, label)
		require.Equal(t, NativeHolderSuccessRead{}, result, label)
		after, at := qualSP224State(t, n.store)
		require.Equal(t, before, after, label)
		require.Equal(t, journal, at, label)
	}

	native := admission.codec
	codec, err := newHolderRecordCodec(native, holderSyntheticFieldBytes)
	require.NoError(t, err)
	records := &pendingFinalRecords{codec: native}
	base, vectors := f2HolderVectors(t)
	token, holder := f2HolderVectorHex(t, base["token"]), f2HolderVectorHex(t, base["wallet"])
	var decisionRaw, decisionKey, sidecar, origin []byte
	var spec nativeHolderSuccessAssociation
	for _, v := range vectors {
		if v.Kind != "certificate_body" || v.Expected["refuse"] != nil || f2HolderVectorNumber(t, v.Expected["nonce"]) != 0 {
			continue
		}
		var role string
		require.NoError(t, json.Unmarshal(v.Expected["role"], &role))
		if role != scopedCDA {
			continue
		}
		ctx := f2HolderContext(base, v.Context)
		origin = f2HolderVectorHex(t, ctx["origin"])
		decisionKey, err = HolderDecisionKey(HolderEligibilityDecision, token, holder)
		require.NoError(t, err)
		body := f2HolderVectorHex(t, ctx["certified_body"])
		d, e := codec.decision(HolderEligibilityDecision, body)
		require.NoError(t, e)
		decisionRaw, err = records.encode(pendingFinalCandidate{key: decisionKey, version: d.version, body: body, origin: origin})
		require.NoError(t, err)
		spec = nativeHolderSuccessAssociation{original: native.hasher.Compute("inert original identity length only"), sourceShard: 1, destinationShard: 1,
			request: f2HolderVectorHex(t, v.Expected["digest"]), certificate: native.hasher.Compute("inert certificate identity length only"),
			authority: NativeHolderOriginAuthority{Purpose: []byte(role), SetID: bytes.Repeat([]byte{1}, 32), Version: d.authority, Hash: f2HolderVectorHex(t, ctx["set_hash"]), CEBHash: f2HolderVectorHex(t, ctx["ceb_hash"]), DependencyHash: f2HolderVectorHex(t, ctx["dependency_hash"])}}
		break
	}
	require.NotEmpty(t, decisionRaw)
	profileKey, err := codec.profileKey(holder)
	require.NoError(t, err)
	profileBody, err := codec.profileBody(0)
	require.NoError(t, err)
	profileRaw, err := records.encode(pendingFinalCandidate{key: profileKey, version: 1, body: profileBody, origin: origin})
	require.NoError(t, err)
	spec.profile = native.hasher.Compute(string(profileRaw))
	sidecar, err = codec.encodeHolderSuccess(spec)
	require.NoError(t, err)
	otherKey := []byte("class/a")
	otherRaw, err := records.encode(pendingFinalCandidate{key: otherKey, version: 1, body: []byte("ordinary co-journaled item data"), origin: origin})
	require.NoError(t, err)
	put := func(kind string, value []byte, fields ...[]byte) {
		k, e := records.key(kind, fields...)
		require.NoError(t, e)
		qualRecordPut(t, n.store, k, value)
	}
	items := [][]byte{}
	for i, raw := range [][]byte{otherRaw, profileRaw, decisionRaw} {
		key := [][]byte{otherKey, profileKey, decisionKey}[i]
		digest := native.hasher.Compute(string(raw))
		items = append(items, digest)
		put(finalityWorkKind, key, origin, digest)
		put("pending", raw, key)
		put("item", digest, origin, key)
	}
	manifest, err := native.frame(items...)
	require.NoError(t, err)
	put("origin", manifest, origin)
	sidecarKey, err := codec.holderSuccessKey(items[2])
	require.NoError(t, err)
	qualRecordPut(t, n.store, sidecarKey, sidecar)
	root, err := n.store.Commit()
	require.NoError(t, err)
	// In the detached format-only data fixture, an interrupted ordered
	// workset cannot associate a profile with a later unrelated record.
	// Read the independently committed malformed sequence and restore the
	// original bytes; no actual origin, admission or authority is supplied.
	damagedOrder, err := native.frame(items[1], items[0], items[2])
	require.NoError(t, err)
	put("origin", damagedOrder, origin)
	interrupted, err := n.store.Commit()
	require.NoError(t, err)
	interruptedHead := NativeHolderCanonicalHead{Version: binary.BigEndian.AppendUint64(nil, 1), Origin: origin, Commitment: items[1]}
	unavailable, _, err := data(interrupted, profileKey, interruptedHead, args.RecipientEvidenceBytes)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	require.Empty(t, unavailable)
	stateRoot, err := n.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, interrupted, stateRoot)
	require.Zero(t, n.store.JournalLen())
	put("origin", manifest, origin)
	restoredRoot, err := n.store.Commit()
	require.NoError(t, err)
	require.Equal(t, root, restoredRoot)
	// Simulate ordinary current finalization clearing original work locators.
	// The independent historical reader must not consult that mutable state.
	put("origin", nil, origin)
	for i, k := range [][]byte{otherKey, profileKey, decisionKey} {
		put(finalityWorkKind, nil, origin, items[i])
		put("pending", nil, k)
		put("item", nil, origin, k)
	}
	live, err := n.store.Commit()
	require.NoError(t, err)
	journal := n.store.JournalLen()
	head := NativeHolderCanonicalHead{Version: binary.BigEndian.AppendUint64(nil, 1), Origin: origin, Commitment: items[1]}
	for i, key := range [][]byte{profileKey, decisionKey} {
		head.Commitment = items[i+1]
		read, used, e := data(root, key, head, args.RecipientEvidenceBytes)
		require.NoError(t, e)
		require.Equal(t, NativeHolderSuccessRead{DecisionEnvelope: decisionRaw, Association: sidecar}, read)
		require.Positive(t, used)
		read, exact, e := data(root, key, head, used)
		require.NoError(t, e)
		require.Equal(t, used, exact)
		require.Equal(t, decisionRaw, read.DecisionEnvelope)
		assertDataRefused(root, key, head, used-1, "one byte below required read budget")
		assertDataRefused(live, key, head, args.RecipientEvidenceBytes, "current compacted workset is not historical data")
	}
	after, err := n.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, live, after)
	require.Equal(t, journal, n.store.JournalLen())

	// Independent ordinary decision DATA with no founding profile item in
	// that origin. A previously existing holder profile is not looked up by
	// the mutable current workset; only that decision’s original sidecar.
	fields, err := native.unframe(decisionRaw, 5)
	require.NoError(t, err)
	origin2 := native.hasher.Compute("second labelled original data")
	decision2, err := records.encode(pendingFinalCandidate{key: decisionKey, version: binary.BigEndian.Uint64(fields[1]), predecessor: fields[2], body: fields[3], origin: origin2})
	require.NoError(t, err)
	digest2 := native.hasher.Compute(string(decision2))
	manifest2, err := native.frame(digest2)
	require.NoError(t, err)
	put("origin", manifest2, origin2)
	put(finalityWorkKind, decisionKey, origin2, digest2)
	put("item", digest2, origin2, decisionKey)
	put("pending", decision2, decisionKey)
	spec.profile = nil
	sidecar2, err := codec.encodeHolderSuccess(spec)
	require.NoError(t, err)
	sidecarKey2, err := codec.holderSuccessKey(digest2)
	require.NoError(t, err)
	qualRecordPut(t, n.store, sidecarKey2, sidecar2)
	root2, err := n.store.Commit()
	require.NoError(t, err)
	head2 := NativeHolderCanonicalHead{Version: fields[1], Origin: origin2, Commitment: digest2}
	read, used, err := data(root2, decisionKey, head2, args.RecipientEvidenceBytes)
	require.NoError(t, err)
	require.Equal(t, NativeHolderSuccessRead{DecisionEnvelope: decision2, Association: sidecar2}, read)
	require.Positive(t, used)
	missing, err := HolderDecisionKey(HolderFinancialCrimeDecision, token, holder)
	require.NoError(t, err)
	assertDataRefused(root2, missing, head2, args.RecipientEvidenceBytes, "missing association")
	assertDataRefused(root2, decisionKey, head2, 1, "insufficient read budget")
	assertDataRefused(nil, decisionKey, head2, args.RecipientEvidenceBytes, "missing root")
	// Native retention can independently lose any of these physical
	// records. Each missing-record root is a separate unavailable-data
	// fixture, not a successful origin or a security proof.
	for _, record := range []struct {
		kind   string
		fields [][]byte
		value  []byte
	}{
		{finalityWorkKind, [][]byte{origin2, digest2}, decisionKey},
		{"item", [][]byte{origin2, decisionKey}, digest2},
		{"pending", [][]byte{decisionKey}, decision2},
	} {
		put(record.kind, nil, record.fields...)
		absentRoot, e := n.store.Commit()
		require.NoError(t, e)
		assertDataRefused(absentRoot, decisionKey, head2, args.RecipientEvidenceBytes, "missing "+record.kind)
		put(record.kind, record.value, record.fields...)
		restoredRoot, e := n.store.Commit()
		require.NoError(t, e)
		require.Equal(t, root2, restoredRoot)
	}
	// The independent detached data boundary refuses a stale query
	// version. No authority is supplied.
	badHead := head2
	badHead.Version = binary.BigEndian.AppendUint64(nil, 2)
	read, _, err = data(root2, decisionKey, badHead, args.RecipientEvidenceBytes)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	require.Empty(t, read)
	// Ordinary persistence damage in the isolated historical data fixture.
	// Both malformed and missing records are distinct storage behaviours.
	{
		put("origin", []byte("incomplete retained data"), origin2)
		damaged, e := n.store.Commit()
		require.NoError(t, e)
		before, journal := qualSP224State(t, n.store)
		result, _, e := data(damaged, decisionKey, head2, args.RecipientEvidenceBytes)
		require.Error(t, e)
		require.Empty(t, result)
		after, at := qualSP224State(t, n.store)
		require.Equal(t, before, after)
		require.Equal(t, journal, at)
		put("origin", manifest2, origin2)
		restored, e := n.store.Commit()
		require.NoError(t, e)
		require.Equal(t, root2, restored)
	}
	qualRecordPut(t, n.store, sidecarKey2, []byte("incomplete retained data"))
	damaged, err := n.store.Commit()
	require.NoError(t, err)
	read, _, err = data(damaged, decisionKey, head2, args.RecipientEvidenceBytes)
	require.Error(t, err)
	require.Empty(t, read)
	after, err = n.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, damaged, after)
	require.Zero(t, n.store.JournalLen())
	qualRecordPut(t, n.store, sidecarKey2, sidecar2)
	restored, err := n.store.Commit()
	require.NoError(t, err)
	require.Equal(t, root2, restored)

	// The detached historical data can contain an out-of-date sidecar
	// version even when every physical record is available. The format
	// reader returns no association in that case; no proof is asserted.
	staleSpec := spec
	staleSpec.authority.Version++
	staleSidecar, err := codec.encodeHolderSuccess(staleSpec)
	require.NoError(t, err)
	qualRecordPut(t, n.store, sidecarKey2, staleSidecar)
	staleRoot, err := n.store.Commit()
	require.NoError(t, err)
	read, _, err = data(staleRoot, decisionKey, head2, args.RecipientEvidenceBytes)
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	require.Empty(t, read)
	staleAfter, err := n.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, staleRoot, staleAfter)
	require.Zero(t, n.store.JournalLen())
	qualRecordPut(t, n.store, sidecarKey2, sidecar2)
	restored, err = n.store.Commit()
	require.NoError(t, err)
	require.Equal(t, root2, restored)

	// Ordinary sidecar unavailable in a retained root: all registered
	// workset bytes alone still cannot supply the detached association.
	qualRecordPut(t, n.store, sidecarKey2, nil)
	root3, err := n.store.Commit()
	require.NoError(t, err)
	assertDataRefused(root3, decisionKey, head2, args.RecipientEvidenceBytes, "missing sidecar")
	after, err = n.store.RootHash()
	require.NoError(t, err)
	require.Equal(t, root3, after)
	require.Zero(t, n.store.JournalLen())

	// Consume the original retained ASSOCIATION DATA via the actual
	// current-lineage reader, after separately committing an exact current
	// FINAL envelope. The previous inert origin-data root survives native
	// compaction. This qualifies the data join only; not a positive holder
	// decision/authority or an admitted original.
	put("origin", nil, origin2)
	put(finalityWorkKind, nil, origin2, digest2)
	put("pending", nil, decisionKey)
	put("item", nil, origin2, decisionKey)
	put("final", decision2, decisionKey)
	// Revision 3 (R1 admission): the original's immutable association and
	// binding record are in committed current state (no delete path exists;
	// the deletion above is a history-only fixture), so the current-lineage
	// reader binds the head without any history read.
	qualRecordPut(t, n.store, sidecarKey2, sidecar2)
	workset2, err := codec.holderWorksetDigest([][]byte{digest2})
	require.NoError(t, err)
	binding2, err := codec.encodeHolderBinding(nativeHolderSuccessBinding{commitment: digest2, version: binary.BigEndian.Uint64(fields[1]),
		origin: origin2, originNonce: 1, originHeaderTimeMs: 1, shard: n.imp.args.SelfShardID, worksetDigest: workset2,
		associationDigest: native.hasher.Compute(string(sidecar2))})
	require.NoError(t, err)
	bindingKey2, err := codec.holderBindingKey(digest2)
	require.NoError(t, err)
	qualRecordPut(t, n.store, bindingKey2, binding2)
	currentRoot, err := n.store.Commit()
	require.NoError(t, err)
	chain := args.HolderPriorChain
	chain.SetLastExecutionInfo(n.tip, &block.ExecutionResult{BaseExecutionResult: &block.BaseExecutionResult{
		HeaderHash: n.tipHash, HeaderNonce: n.tip.GetNonce(), HeaderRound: n.tip.GetRound(), HeaderEpoch: n.tip.GetEpoch(), RootHash: currentRoot,
	}})
	selection := &r41RetainedAssociationDataScope{FinalityEvidenceSource: n.src, parent: bytes.Clone(n.tipHash),
		parentRoot: currentRoot, originRoot: root2, key: decisionKey, head: head2, limit: args.RecipientEvidenceBytes}
	args.Source = selection
	n.imp, err = NewFinalityImport(args)
	require.NoError(t, err)
	selection.reader = n.imp.NativeHolderSuccessData(selection)
	require.NotNil(t, selection.reader)
	// The evaluated clock uses the same enabled flags as the native reader.
	clock, err := NewEvaluatedHeaderTime(flags, args.Marshaller, args.Hasher)
	require.NoError(t, err)
	h := n.next(false)
	require.NoError(t, h.SetTimeStamp(20))
	require.NoError(t, n.begin(h))
	ctx, err := clock.BeginBound(h, func() (func(), error) { return func() {}, nil }, func() error { return nil })
	require.NoError(t, err)
	defer func() { clock.Reset(); n.imp.EndBlock(false); require.NoError(t, n.store.RevertToSnapshot(0)) }()
	selection.header = ctx
	before, journal := qualSP224State(t, n.store)
	got, err := n.imp.currentHolderLineage(ctx, decisionKey, decision2, digest2)
	require.NoError(t, err)
	require.Equal(t, currentRoot, got.root)
	require.Equal(t, decision2, got.encoded)
	require.Equal(t, digest2, got.commitment)
	require.Zero(t, selection.reads, "revision 3: a decision head reads no history")
	assertLineageUnavailable := func(want error) {
		t.Helper()
		root, at := qualSP224State(t, n.store)
		root = bytes.Clone(root)
		result, e := n.imp.currentHolderLineage(ctx, decisionKey, decision2, digest2)
		require.ErrorIs(t, e, want)
		require.Equal(t, holderPriorObservation{}, result)
		readback, journal := qualSP224State(t, n.store)
		require.Equal(t, root, readback)
		require.Equal(t, at, journal)
	}
	// Revision 3: unavailable or incomplete retained history is not read
	// for a decision head, so it no longer changes the result.
	selection.unavailable = true
	_, err = n.imp.currentHolderLineage(ctx, decisionKey, decision2, digest2)
	require.NoError(t, err)
	selection.unavailable = false
	selection.dataUnavailable = true
	_, err = n.imp.currentHolderLineage(ctx, decisionKey, decision2, digest2)
	require.NoError(t, err)
	selection.dataUnavailable = false
	require.Zero(t, selection.reads)
	_ = assertLineageUnavailable
	_, err = n.imp.currentHolderLineage(ctx, decisionKey, decision2, digest2)
	require.NoError(t, err)
	// A detached skipped-version candidate is not evidence of a first
	// or next canonical head, even with a valid frame and exact parent.
	missingCandidate, err := records.encode(pendingFinalCandidate{key: missing, version: 2, body: fields[3], origin: origin2})
	require.NoError(t, err)
	reads := selection.reads
	_, err = n.imp.currentHolderLineage(ctx, missing, missingCandidate, native.hasher.Compute(string(missingCandidate)))
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	skippedCandidate, err := records.encode(pendingFinalCandidate{key: decisionKey, version: 3, predecessor: digest2, body: fields[3], origin: origin2})
	require.NoError(t, err)
	_, err = n.imp.currentHolderLineage(ctx, decisionKey, skippedCandidate, native.hasher.Compute(string(skippedCandidate)))
	require.ErrorIs(t, err, ErrHolderDecisionAdmission)
	require.Equal(t, reads, selection.reads, "invalid lineage cannot reach the association owner")
	after, afterJournal := qualSP224State(t, n.store)
	require.Equal(t, before, after)
	require.Equal(t, journal, afterJournal)
}

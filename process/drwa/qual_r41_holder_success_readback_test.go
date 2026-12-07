package drwa

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/mock"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/dataRetriever/blockchain"
	"github.com/stretchr/testify/require"
)

// Test-scoped R22/SP2-22/23 NativeHolderSuccessHistorySource: the
// independently selected root and workset of an inert storage specimen.
// The original native data reader performs the real physical lookup. No
// original success, appointment, certificate or positive import is claimed;
// the preflight is a read-only component predicate, never the importer effect.
type r41SuccessHistoryReadback struct {
	*f1NativeHolderHistorySourceFixture
	data           NativeHolderSuccessDataReader
	root, evidence []byte
	heads          map[string]NativeHolderCanonicalHead
	limit          int
	unavailable    bool
	incomplete     bool
}

func (h *r41SuccessHistoryReadback) IsInterfaceNil() bool { return h == nil }

func (h *r41SuccessHistoryReadback) ReadHolderSuccessAssociation(*HeaderTimeContext, []byte, NativeHolderCanonicalHead) (NativeHolderSuccessRead, error) {
	return NativeHolderSuccessRead{}, errF2PriorUnavailable
}

func (h *r41SuccessHistoryReadback) ReadHolderSuccessPromotion(key []byte, head NativeHolderCanonicalHead, root, evidence []byte) (NativeHolderSuccessRead, error) {
	want, ok := h.heads[string(key)]
	if h.unavailable || !ok || !bytes.Equal(root, h.root) || !bytes.Equal(evidence, h.evidence) ||
		!bytes.Equal(head.Version, want.Version) || !bytes.Equal(head.Origin, want.Origin) || !bytes.Equal(head.Commitment, want.Commitment) {
		return NativeHolderSuccessRead{}, errF2PriorUnavailable
	}
	read, _, err := h.data(root, key, head, h.limit)
	if err == nil && h.incomplete {
		// Detached incomplete return from independent storage service.
		// Only a read-only refusal test; no substituted evidence succeeds.
		read.Association = nil
	}
	return read, err
}

var _ NativeHolderSuccessHistorySource = (*r41SuccessHistoryReadback)(nil)

func TestQualR41HolderSuccessPreflightDetachedReadback(t *testing.T) {
	for _, first := range []bool{true, false} {
		name := "decision only"
		if first {
			name = "profile and decision"
		}
		t.Run(name, func(t *testing.T) {
			n := newSP222Node(t, 1, true)
			args := n.imp.args
			args.Activation = func(uint32, uint64) error { return nil }
			gate, err := NewLocalDependencyGate(ArgsLocalDependencyGate{Accounts: n.store, Marshaller: args.Marshaller, Hasher: args.Hasher, RecordBytes: 4096})
			require.NoError(t, err)
			require.NoError(t, gate.InstallCEBDecoder())
			a, err := NewHolderDecisionAdmission(ArgsHolderDecisionAdmission{Accounts: n.store, Marshaller: args.Marshaller, Hasher: args.Hasher,
				Coordinator: sp238SCoordinator(t, 1), RecordBytes: 4096, Dependencies: gate, Setup: &SetupShard{}})
			require.NoError(t, err)
			writer, err := NewHolderNativeWriter(a)
			require.NoError(t, err)
			require.NoError(t, a.SetAuthority(writer))
			history := &r41SuccessHistoryReadback{
				f1NativeHolderHistorySourceFixture: &f1NativeHolderHistorySourceFixture{f1NativeHolderHistoryFixture: &f1NativeHolderHistoryFixture{}, sp222Source: n.src},
				heads:                              make(map[string]NativeHolderCanonicalHead), limit: 1 << 16,
				evidence: a.codec.hasher.Compute("detached preflight component context"),
			}
			require.NoError(t, writer.BindNativeRecordOwners(history, nil, nil))
			args.Source, args.Classes = history, writer.FinalityClasses()
			args.HolderPriorChain, err = blockchain.NewBlockChain(&mock.AppStatusHandlerStub{})
			require.NoError(t, err)
			_, flags := qualHeaderTimeOwnerAndFlags(t)
			flags.IsFlagEnabledInEpochCalled = func(flag core.EnableEpochFlag, _ uint32) bool { return flag == common.SupernovaFlag }
			args.HolderPriorFlags, args.RecipientProofTrieDepth, args.RecipientEvidenceBytes = flags, 5, history.limit
			owner, err := NewFinalityImport(args)
			require.NoError(t, err)
			history.data = owner.NativeHolderSuccessData(history)
			require.NotNil(t, history.data)
			codec, err := newHolderRecordCodec(a.codec, holderSyntheticFieldBytes)
			require.NoError(t, err)
			// Use existing normative inert H12 vector bytes; no signing or
			// selection of a live holder identity is performed.
			base, vectors := f2HolderVectors(t)
			token, holder := f2HolderVectorHex(t, base["token"]), f2HolderVectorHex(t, base["wallet"])
			var candidate pendingFinalCandidate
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
				key, err := HolderDecisionKey(HolderEligibilityDecision, token, holder)
				require.NoError(t, err)
				body := f2HolderVectorHex(t, ctx["certified_body"])
				rec, err := codec.decision(HolderEligibilityDecision, body)
				require.NoError(t, err)
				candidate = pendingFinalCandidate{key: key, version: rec.version, body: body, origin: f2HolderVectorHex(t, ctx["origin"])}
				break
			}
			require.NotEmpty(t, candidate.key)
			var candidates []pendingFinalCandidate
			if first {
				key, err := codec.profileKey(holder)
				require.NoError(t, err)
				body, err := codec.profileBody(0)
				require.NoError(t, err)
				candidates = append(candidates, pendingFinalCandidate{key: key, version: 1, body: body, origin: candidate.origin})
			}
			candidates = append(candidates, candidate)
			records := &pendingFinalRecords{codec: a.codec}
			var prepared []preparedFinalPromotion
			var manifest [][]byte
			put := func(kind string, value []byte, fields ...[]byte) {
				key, err := records.key(kind, fields...)
				require.NoError(t, err)
				qualRecordPut(t, n.store, key, value)
			}
			for _, item := range candidates {
				p, err := records.preparePromotion(item, history.evidence)
				require.NoError(t, err)
				digest := a.codec.hasher.Compute(string(p.encoded))
				prepared = append(prepared, p)
				manifest = append(manifest, digest)
				history.heads[string(item.key)] = NativeHolderCanonicalHead{Version: binary.BigEndian.AppendUint64(nil, item.version), Commitment: digest, Origin: item.origin}
				put(finalityWorkKind, item.key, item.origin, digest)
				put("pending", p.encoded, item.key)
				put("item", digest, item.origin, item.key)
			}
			frame, err := a.codec.frame(manifest...)
			require.NoError(t, err)
			put("origin", frame, candidate.origin)
			// No success association is written: only the real authenticated
			// original writer may supply that record under entry 264.

			history.root, err = n.store.Commit()
			require.NoError(t, err)
			// Component-only input at the original preflight boundary.
			// Never call promotion, set a writer permit, or publish an effect.
			owner.canonical, owner.canonicalRoot, owner.evidence = bytes.Clone(candidate.origin), bytes.Clone(history.root), bytes.Clone(history.evidence)
			host := (*finalityHost)(owner)
			before, journal := qualSP224State(t, n.store)
			require.False(t, host.requiresHolderSuccessPreflight(nil))
			require.True(t, host.requiresHolderSuccessPreflight(prepared))
			require.ErrorIs(t, host.preflightHolderSuccess(prepared), ErrHolderDecisionAdmission)
			// Non-holder work does not request holder-only readback.
			detached, err := records.preparePromotion(pendingFinalCandidate{key: []byte("class/ordinary"), version: 1,
				body: []byte("co-journalled data"), origin: candidate.origin}, history.evidence)
			require.NoError(t, err)
			require.False(t, host.requiresHolderSuccessPreflight([]preparedFinalPromotion{detached}))
			require.NoError(t, host.preflightHolderSuccess([]preparedFinalPromotion{detached}))
			// Ordinary read-context unavailability cannot become successful
			// association data, even while the fixture root remains retained.
			owner.canonicalRoot = nil
			require.ErrorIs(t, host.preflightHolderSuccess(prepared), ErrHolderDecisionAdmission)
			owner.canonicalRoot = bytes.Clone(history.root)
			if first {
				// An incomplete detached pair cannot satisfy the ordered
				// structural preflight; no promotion or journal is invoked.
				require.ErrorIs(t, host.preflightHolderSuccess(prepared[:1]), ErrHolderDecisionAdmission)
				require.ErrorIs(t, host.preflightHolderSuccess(prepared[1:]), ErrHolderDecisionAdmission)
			}
			history.unavailable = true
			require.ErrorIs(t, host.preflightHolderSuccess(prepared), errF2PriorUnavailable)
			history.unavailable = false
			history.incomplete = true
			require.ErrorIs(t, host.preflightHolderSuccess(prepared), ErrHolderDecisionAdmission)
			history.incomplete = false
			require.ErrorIs(t, host.preflightHolderSuccess(prepared), ErrHolderDecisionAdmission)
			// Ordinary unpublished construction with absent holder classes,
			// no class-policy binding, or no original authority. Not even the
			// read-only native preflight can accept these incomplete owners.
			missingArgs := args
			missingArgs.Classes = n.imp.args.Classes
			missing, err := NewFinalityImport(missingArgs)
			require.NoError(t, err)
			require.False(t, (*finalityHost)(missing).requiresHolderSuccessPreflight(prepared))
			require.ErrorIs(t, (*finalityHost)(missing).preflightHolderSuccess(prepared), ErrHolderDecisionAdmission)
			otherAdmission, err := NewHolderDecisionAdmission(a.args)
			require.NoError(t, err)
			otherWriter, err := NewHolderNativeWriter(otherAdmission)
			require.NoError(t, err)
			missingArgs.Classes = otherWriter.FinalityClasses()
			missing, err = NewFinalityImport(missingArgs)
			require.NoError(t, err)
			require.ErrorIs(t, (*finalityHost)(missing).preflightHolderSuccess(prepared), ErrHolderDecisionAdmission)
			require.NoError(t, otherWriter.BindNativeRecordOwners(history, nil, nil))
			require.ErrorIs(t, (*finalityHost)(missing).preflightHolderSuccess(prepared), ErrHolderDecisionAdmission)
			// The actual original history is required. A separately
			// constructed unpublished owner with the same readable store
			// but no such history cannot establish the data path.
			unboundArgs := args
			unboundArgs.Source = n.src
			unbound, err := NewFinalityImport(unboundArgs)
			require.NoError(t, err)
			_, required, err := writer.decision.owner().(*holderNativeClassOwner).nativeHolderSuccessSource(unbound)
			require.True(t, required)
			require.ErrorIs(t, err, ErrHolderDecisionAdmission)
			require.ErrorIs(t, (*finalityHost)(unbound).preflightHolderSuccess(prepared), ErrHolderDecisionAdmission)
			source, required, err := writer.decision.owner().(*holderNativeClassOwner).nativeHolderSuccessSource(owner)
			require.NoError(t, err)
			require.True(t, required)
			require.Same(t, history, source)
			after, at := qualSP224State(t, n.store)
			require.Equal(t, before, after)
			require.Equal(t, journal, at)
		})
	}
}

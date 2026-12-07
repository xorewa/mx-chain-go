package drwa

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/multiversx/mx-chain-core-go/hashing/sha256"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// Only an inert class/proof owner for a native storage and journal fixture.
// Not registered or used by the live finality importer.
type f2ProfileCompositionFixture struct {
	*pendingFinalTestHost
	err             error
	proofCalls      int
	afterInitialize func()
}

func (h *f2ProfileCompositionFixture) VerifyHolderProfileComposition(_ HolderDecisionView, _, _, _, _, _ []byte) error {
	h.proofCalls++
	return h.err
}
func (h *f2ProfileCompositionFixture) IsInterfaceNil() bool { return h == nil }
func (h *f2ProfileCompositionFixture) Initialize(candidate []byte) (*vmcommon.VMOutput, error) {
	out, err := h.pendingFinalTestHost.Initialize(candidate)
	if err == nil && h.afterInitialize != nil {
		h.afterInitialize()
	}
	return out, err
}

func f2ProfileDecisionBody(t *testing.T, codec *holderRecordCodec, r HolderDecisionRequest, control uint64, positive bool) []byte {
	t.Helper()
	u := func(n uint64) []byte { return binary.BigEndian.AppendUint64(nil, n) }
	on := byte(0)
	if positive {
		on = 1
	}
	fields := [][]byte{r.Token, r.Holder, u(r.CEBEpoch), u(r.Version), u(control)}
	if r.Class == HolderEligibilityDecision {
		fields = append(fields, []byte{on}, []byte{on}, []byte{on}, []byte{0}, []byte{0}, u(0), u(8000))
	} else {
		fields = append(fields, []byte{on}, u(8000))
	}
	fields = append(fields, bytes.Repeat([]byte{1}, 32), u(1))
	body, err := codec.frame(fields...)
	require.NoError(t, err)
	return body
}

func TestQualF2NativeProfileDecisionComposition(t *testing.T) {
	for _, class := range []HolderDecisionClass{HolderEligibilityDecision, HolderFinancialCrimeDecision} {
		t.Run(string(class), func(t *testing.T) {
			w := sp241SNew(t, "preserve-and-close", "OPEN")
			codec, err := newHolderRecordCodec(w.a.codec, holderSyntheticFieldBytes)
			require.NoError(t, err)
			req := w.request(1)
			req.Class = class
			req.Body = f2ProfileDecisionBody(t, codec, req, 0, true)
			origin := bytes.Repeat([]byte{2}, 32)
			pkey, err := codec.profileKey(req.Holder)
			require.NoError(t, err)
			dkey, err := HolderDecisionKey(req.Class, req.Token, req.Holder)
			require.NoError(t, err)
			pbody, err := codec.profileBody(0)
			require.NoError(t, err)
			pc := pendingFinalCandidate{key: pkey, version: 1, body: pbody, origin: origin}
			dc := pendingFinalCandidate{key: dkey, version: 1, body: req.Body, origin: origin}
			pe, err := w.a.heads.encode(pc)
			require.NoError(t, err)
			de, err := w.a.heads.encode(dc)
			require.NoError(t, err)
			host := &f2ProfileCompositionFixture{pendingFinalTestHost: &pendingFinalTestHost{expected: map[string]bool{string(pe): true, string(de): true}}}
			stage := func(r HolderDecisionRequest, origin []byte, h holderProfileCompositionOwner) error {
				owner, e := NewRollbackContainment(w.n.store)
				require.NoError(t, e)
				e = owner.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
					return stageOwnedHolderProfileDecision(op, w.a, h, r, origin)
				})
				if e == nil {
					_, _, e = owner.Commit()
				}
				return e
			}
			// Other native operations may legitimately register items under
			// this same executing block origin, before and after this one.
			other := func(name string, nativeOrigin []byte) (pendingFinalCandidate, []byte) {
				c := pendingFinalCandidate{key: []byte(name), version: 1, body: []byte("ordinary fixture native record"), origin: nativeOrigin}
				encoded, e := w.a.heads.encode(c)
				require.NoError(t, e)
				host.expected[string(encoded)] = true
				owner, e := NewRollbackContainment(w.n.store)
				require.NoError(t, e)
				r := &pendingFinalRecords{codec: w.a.codec, boundary: owner, host: host}
				require.NoError(t, r.stage(c))
				_, _, e = owner.Commit()
				require.NoError(t, e)
				return c, w.a.codec.hasher.Compute(string(encoded))
			}
			before, beforeDigest := other("fixture native prior item", origin)
			root, journal := w.n.root(), w.n.store.JournalLen()
			host.err = errors.New("fixture first proofs unavailable")
			require.Error(t, stage(req, origin, host))
			host.err = nil
			require.Error(t, stage(req, nil, host))
			require.Error(t, stage(req, origin, nil))
			// A native owner configured outside the approved localnet caps
			// is not admitted; neither limit is supplied by the request.
			for _, badLimit := range []int{0, 31, 4097} {
				w.a.codec.maxBytes = badLimit
				require.Error(t, stage(req, origin, host))
				w.a.codec.maxBytes = holderSyntheticRecordBytes
			}
			badClass := req
			badClass.Class = "invalid class"
			require.Error(t, stage(badClass, origin, host))
			_, err = stageOwnedHolderProfileDecision(nil, w.a, host, req, origin)
			require.Error(t, err)
			badVersion := req
			badVersion.Version = 2
			badVersion.Body = f2ProfileDecisionBody(t, codec, badVersion, 0, true)
			require.Error(t, stage(badVersion, origin, host))
			badEpoch := req
			badEpoch.CEBEpoch = 2
			badEpoch.Body = f2ProfileDecisionBody(t, codec, badEpoch, 0, true)
			require.Error(t, stage(badEpoch, origin, host))
			bad := req
			bad.Body = f2ProfileDecisionBody(t, codec, bad, 1, true)
			require.Error(t, stage(bad, origin, host))
			bad.Body = f2ProfileDecisionBody(t, codec, bad, 0, false)
			require.Error(t, stage(bad, origin, host))
			bad.Body = nil
			require.Error(t, stage(bad, origin, host))
			bad = req
			bad.Version++
			require.Error(t, stage(bad, origin, host))
			host.expected[string(de)] = false
			require.Error(t, stage(req, origin, host), "second class admission refuses and rolls back entire original journal")
			require.Equal(t, root, w.n.root())
			require.Equal(t, journal, w.n.store.JournalLen())
			host.expected[string(de)] = true
			require.NoError(t, stage(req, origin, host))
			require.Equal(t, 3, host.proofCalls)
			for _, key := range [][]byte{pkey, dkey} {
				f, _, e := w.a.heads.final(key)
				require.NoError(t, e)
				require.Empty(t, f)
			}
			require.Empty(t, w.n.value(pkey), "no direct profile storage")
			commits := [][]byte{beforeDigest, w.a.codec.hasher.Compute(string(pe)), w.a.codec.hasher.Compute(string(de))}
			items, e := w.a.heads.originItems(origin)
			require.NoError(t, e)
			require.Equal(t, commits, items)
			require.Error(t, stage(req, origin, host), "occupied profile and decision do not reinitialize")
			after, afterDigest := other("fixture native subsequent item", origin)
			commits = append(commits, afterDigest)
			items, e = w.a.heads.originItems(origin)
			require.NoError(t, e)
			require.Equal(t, commits, items)
			// Exact native result promotion component, with synthetic proof
			// witness and no admitted real finality provider.
			witness := []byte("unit-test witness")
			promote := func() error {
				owner, e := NewRollbackContainment(w.n.store)
				require.NoError(t, e)
				r := &pendingFinalRecords{codec: w.a.codec, boundary: owner, host: host}
				e = r.promoteResult([]pendingFinalPromotion{{before, witness}, {pc, witness}, {dc, witness}, {after, witness}}, commits, 4, codec.native.maxBytes)
				if e == nil {
					_, _, e = owner.Commit()
				}
				return e
			}
			host.check = func(phase string, item []byte) error {
				if phase == "canonical" && bytes.Equal(item, de) {
					return errors.New("fixture proof unavailable")
				}
				return nil
			}
			root, journal = w.n.root(), w.n.store.JournalLen()
			require.Error(t, promote())
			require.Equal(t, root, w.n.root())
			require.Equal(t, journal, w.n.store.JournalLen())
			host.check = nil
			require.NoError(t, promote())
			for _, c := range []pendingFinalCandidate{before, after} {
				final, digest, e := w.a.heads.final(c.key)
				require.NoError(t, e)
				require.NotEmpty(t, final)
				require.NotEmpty(t, digest)
			}
			items, e = w.a.heads.originItems(origin)
			require.NoError(t, e)
			require.Empty(t, items)
			f, _, e := w.a.heads.final(pkey)
			require.NoError(t, e)
			require.Equal(t, pe, f)
			epoch, e := codec.profileEnvelope(pkey, f)
			require.NoError(t, e)
			require.Zero(t, epoch)
			f, digest, e := w.a.heads.final(dkey)
			require.NoError(t, e)
			require.Equal(t, de, f)
			req.Version = 2
			req.Predecessor = digest
			req.Body = f2ProfileDecisionBody(t, codec, req, 0, true)
			origin2 := bytes.Repeat([]byte{3}, 32)
			_, successorPrefix := other("fixture native successor prefix", origin2)
			dc2 := pendingFinalCandidate{key: dkey, version: 2, predecessor: digest, body: req.Body, origin: origin2}
			de2, e := w.a.heads.encode(dc2)
			require.NoError(t, e)
			host.expected[string(de2)] = true
			bad = req
			bad.Body = f2ProfileDecisionBody(t, codec, bad, 1, true)
			require.Error(t, stage(bad, origin2, host))
			require.NoError(t, stage(req, origin2, host))
			items, e = w.a.heads.originItems(origin2)
			require.NoError(t, e)
			require.Equal(t, [][]byte{successorPrefix, w.a.codec.hasher.Compute(string(de2))}, items)
			f, _, e = w.a.heads.final(pkey)
			require.NoError(t, e)
			require.Equal(t, pe, f)
			_, e = codec.profileEnvelope(pkey, []byte{0})
			require.Error(t, e)
		})
	}
}

// Entry-184 exact proposed KATs. The originating entry-181 vectors are
// unchanged; the literal commitments below are the independently computed
// review replacement specimens, neither certificate nor finality proof.
func TestQualF2NativeProfileOrderedManifestKAT(t *testing.T) {
	base, vectors := f2HolderVectors(t)
	native := sp238SCodec(t, qualRegistrationStore(t, 0))
	codec, err := newHolderRecordCodec(native, 2048)
	require.NoError(t, err)
	records := &pendingFinalRecords{codec: native}
	holder, origin := f2HolderVectorHex(t, base["wallet"]), f2HolderVectorHex(t, base["origin"])
	k, err := codec.profileKey(holder)
	require.NoError(t, err)
	body, err := codec.profileBody(0)
	require.NoError(t, err)
	profile, err := records.encode(pendingFinalCandidate{key: k, version: 1, body: body, origin: origin})
	require.NoError(t, err)
	pHash := native.hasher.Compute(string(profile))
	require.Equal(t, "bf3b6409500dc600f8e865804e4145c17792ea0b7bc52a06171c1394c97a950b", hex.EncodeToString(pHash))
	expected := map[string]string{
		"outer-first-eligibility": "163995bb60014065d62fb0a82632a246667f8b15f197fcdfb6916313bc154706",
		"outer-first-crime":       "45f292de411b2ed874405a398d3652f97b57f9c5945af38eb0d462bbb674ec1a",
	}
	seen := 0
	for _, v := range vectors {
		want, ok := expected[v.Name]
		if !ok {
			continue
		}
		seen++
		dec, err := hex.DecodeString(v.Hex)
		require.NoError(t, err)
		fields, err := codec.fields(dec, 5)
		require.NoError(t, err)
		encoded, err := records.encode(pendingFinalCandidate{key: fields[0], version: 1, body: fields[3], origin: origin})
		require.NoError(t, err)
		require.Equal(t, dec, encoded)
		dHash := native.hasher.Compute(string(encoded))
		require.Equal(t, want, hex.EncodeToString(dHash))
		manifest, err := native.frame(pHash, dHash)
		require.NoError(t, err)
		require.Equal(t, "0a20bf3b6409500dc600f8e865804e4145c17792ea0b7bc52a06171c1394c97a950b0a20"+want, hex.EncodeToString(manifest))
	}
	require.Equal(t, 2, seen)
}

// Ordinary unavailable or inconsistent storage fixtures: no permission is
// supplied by a read failure or failed structural decode.
func TestQualF2NativeProfileCompositionReadErrors(t *testing.T) {
	for _, mode := range []string{"profile-read", "decision-read", "manifest-read", "manifest-owner-unavailable", "decision-body", "no-profile-with-decision", "profile-envelope", "bounded-item", "bounded-field"} {
		t.Run(mode, func(t *testing.T) {
			w := sp241SNew(t, "preserve-and-close", "OPEN")
			codec, err := newHolderRecordCodec(w.a.codec, holderSyntheticFieldBytes)
			require.NoError(t, err)
			req := w.request(1)
			req.Body = f2ProfileDecisionBody(t, codec, req, 0, true)
			origin := bytes.Repeat([]byte{2}, 32)
			pk, err := codec.profileKey(req.Holder)
			require.NoError(t, err)
			dk, err := HolderDecisionKey(req.Class, req.Token, req.Holder)
			require.NoError(t, err)
			pstore, err := w.a.heads.key("final", pk)
			require.NoError(t, err)
			dstore, err := w.a.heads.key("final", dk)
			require.NoError(t, err)
			mstore, err := w.a.heads.key("origin", origin)
			require.NoError(t, err)
			switch mode {
			case "profile-read":
				w.n.put(pstore, []byte("fixture corrupt data"))
			case "decision-read":
				w.n.put(dstore, []byte("fixture corrupt data"))
			case "manifest-read":
				w.n.put(mstore, []byte("fixture corrupt data"))
			case "manifest-owner-unavailable":
				manifest, err := codec.native.frame(bytes.Repeat([]byte{7}, 32))
				require.NoError(t, err)
				w.n.put(mstore, manifest)
			case "decision-body", "no-profile-with-decision":
				body := req.Body
				if mode == "decision-body" {
					body = []byte("fixture corrupt body")
				}
				old, err := w.a.heads.encode(pendingFinalCandidate{key: dk, version: 1, body: body, origin: origin})
				require.NoError(t, err)
				w.n.put(dstore, old)
				req.Version = 2
				req.Predecessor = codec.native.hasher.Compute(string(old))
				req.Body = f2ProfileDecisionBody(t, codec, req, 0, true)
			case "profile-envelope":
				body, err := codec.profileBody(0)
				require.NoError(t, err)
				record, err := w.a.heads.encode(pendingFinalCandidate{key: pk, version: 2, body: body, origin: origin})
				require.NoError(t, err)
				w.n.put(pstore, record)
			case "bounded-item":
				// The fixed holder field and frame limits are not tunable.
				req.Body = bytes.Repeat([]byte{1}, holderSyntheticRecordBytes+1)
			case "bounded-field":
				fields, e := codec.fields(req.Body, 14)
				require.NoError(t, e)
				fields[12] = bytes.Repeat([]byte{1}, holderSyntheticFieldBytes+1)
				req.Body, e = batch.New(fields...).Marshal()
				require.NoError(t, e)
				require.Less(t, len(req.Body), holderSyntheticRecordBytes)
			}
			host := &f2ProfileCompositionFixture{pendingFinalTestHost: &pendingFinalTestHost{}}
			if mode == "manifest-owner-unavailable" {
				host.err = errors.New("fixture native block workset provenance unavailable")
			}
			_, err = w.n.store.Commit()
			require.NoError(t, err)
			owner, err := NewRollbackContainment(w.n.store)
			require.NoError(t, err)
			root, journal := w.n.root(), w.n.store.JournalLen()
			err = owner.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
				return stageOwnedHolderProfileDecision(op, w.a, host, req, origin)
			})
			require.Error(t, err)
			require.Equal(t, root, w.n.root())
			require.Equal(t, journal, w.n.store.JournalLen())
		})
	}
}

// A transient read failure from the same native account adapter, not a
// claimant-controlled root or alternate storage implementation.
type f2ProfileReadFault struct {
	state.AccountsAdapter
	remaining int
	err       error
}

func (s *f2ProfileReadFault) GetExistingAccount(address []byte) (vmcommon.AccountHandler, error) {
	if bytes.Equal(address, core.SystemAccountAddress) {
		s.remaining--
		if s.remaining == 0 {
			return nil, s.err
		}
	}
	return s.AccountsAdapter.GetExistingAccount(address)
}

func TestQualF2NativeProfileCompositionTransientRead(t *testing.T) {
	for _, at := range []int{4, 5, 6, 7, 8} {
		w := sp241SNew(t, "preserve-and-close", "OPEN")
		codec, err := newHolderRecordCodec(w.a.codec, holderSyntheticFieldBytes)
		require.NoError(t, err)
		req := w.request(1)
		req.Body = f2ProfileDecisionBody(t, codec, req, 0, true)
		host := &f2ProfileCompositionFixture{pendingFinalTestHost: &pendingFinalTestHost{}}
		fault := &f2ProfileReadFault{AccountsAdapter: w.n.store.AccountsAdapter, remaining: at, err: errors.New("fixture transient native read failure")}
		w.n.store.AccountsAdapter = fault
		owner, err := NewRollbackContainment(w.n.store)
		require.NoError(t, err)
		root, journal := w.n.root(), w.n.store.JournalLen()
		err = owner.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
			return stageOwnedHolderProfileDecision(op, w.a, host, req, bytes.Repeat([]byte{1}, 32))
		})
		require.ErrorIs(t, err, fault.err)
		require.Equal(t, root, w.n.root())
		require.Equal(t, journal, w.n.store.JournalLen())
		require.Zero(t, host.proofCalls)
	}
}

// The native account read fails during the post-stage recheck. This tests
// ordinary storage availability and the original journal's rollback on error.
func TestQualF2NativeProfileCompositionPostStageRead(t *testing.T) {
	w := sp241SNew(t, "preserve-and-close", "OPEN")
	codec, err := newHolderRecordCodec(w.a.codec, holderSyntheticFieldBytes)
	require.NoError(t, err)
	req := w.request(1)
	req.Body = f2ProfileDecisionBody(t, codec, req, 0, true)
	origin := bytes.Repeat([]byte{4}, 32)
	key, err := codec.profileKey(req.Holder)
	require.NoError(t, err)
	body, err := codec.profileBody(0)
	require.NoError(t, err)
	encoded, err := w.a.heads.encode(pendingFinalCandidate{key: key, version: 1, body: body, origin: origin})
	require.NoError(t, err)
	fault := &f2ProfileReadFault{AccountsAdapter: w.n.store.AccountsAdapter, err: errors.New("fixture post-stage native read failure")}
	w.n.store.AccountsAdapter = fault
	host := &f2ProfileCompositionFixture{pendingFinalTestHost: &pendingFinalTestHost{expected: map[string]bool{string(encoded): true}}, afterInitialize: func() { fault.remaining = 10 }}
	owner, err := NewRollbackContainment(w.n.store)
	require.NoError(t, err)
	root, journal := w.n.root(), w.n.store.JournalLen()
	err = owner.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		return stageOwnedHolderProfileDecision(op, w.a, host, req, origin)
	})
	require.ErrorIs(t, err, fault.err)
	require.Equal(t, root, w.n.root())
	require.Equal(t, journal, w.n.store.JournalLen())
	require.Equal(t, 1, host.proofCalls)
}

// Fail only a normal native serialization call. Existing native marshaler and
// owned state remain the implementation; no unapproved wire form is accepted.
type f2ProfileMarshalFault struct {
	marshal.Marshalizer
	match      func(*batch.Batch) bool
	occurrence int
	count      int
}

func (f *f2ProfileMarshalFault) Marshal(value interface{}) ([]byte, error) {
	if b, ok := value.(*batch.Batch); ok && f.match(b) {
		f.count++
		if f.count == f.occurrence {
			return nil, errors.New("fixture native serialization unavailable")
		}
	}
	return f.Marshalizer.Marshal(value)
}

func TestQualF2NativeProfileCompositionCodecFault(t *testing.T) {
	for _, mode := range []string{"native-hasher", "profile-key", "profile-body", "encoded-item", "bounded-roundtrip", "native-prepare"} {
		t.Run(mode, func(t *testing.T) {
			w := sp241SNew(t, "preserve-and-close", "OPEN")
			codec, err := newHolderRecordCodec(w.a.codec, holderSyntheticFieldBytes)
			require.NoError(t, err)
			req := w.request(1)
			req.Body = f2ProfileDecisionBody(t, codec, req, 0, true)
			key, err := codec.profileKey(req.Holder)
			require.NoError(t, err)
			fault := &f2ProfileMarshalFault{Marshalizer: w.a.codec.marshaller, occurrence: 1}
			switch mode {
			case "native-hasher":
				w.a.codec.hasher = sha256.NewSha256()
			case "profile-key":
				fault.match = func(b *batch.Batch) bool { return len(b.Data) == 1 && bytes.Equal(b.Data[0], req.Holder) }
			case "profile-body":
				fault.match = func(b *batch.Batch) bool {
					return len(b.Data) == 2 && bytes.Equal(b.Data[0], []byte{1}) && bytes.Equal(b.Data[1], make([]byte, 8))
				}
			default:
				fault.match = func(b *batch.Batch) bool { return len(b.Data) == 5 && bytes.Equal(b.Data[0], key) }
				if mode == "bounded-roundtrip" {
					fault.occurrence = 2
				}
				if mode == "native-prepare" {
					fault.occurrence = 3
				}
			}
			if fault.match != nil {
				w.a.codec.marshaller = fault
			}
			host := &f2ProfileCompositionFixture{pendingFinalTestHost: &pendingFinalTestHost{}}
			owner, err := NewRollbackContainment(w.n.store)
			require.NoError(t, err)
			root, journal := w.n.root(), w.n.store.JournalLen()
			err = owner.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
				return stageOwnedHolderProfileDecision(op, w.a, host, req, bytes.Repeat([]byte{6}, 32))
			})
			require.Error(t, err)
			if fault.match != nil {
				require.GreaterOrEqual(t, fault.count, fault.occurrence)
			}
			require.Equal(t, root, w.n.root())
			require.Equal(t, journal, w.n.store.JournalLen())
		})
	}
}

package drwa

import (
	stded25519 "crypto/ed25519"
	"errors"
	"fmt"
	"math/big"
	"testing"

	"github.com/stretchr/testify/require"
)

// SP2-69 campaign C2: quorum and certificate verification.
//
// Target: verifyProgrammeAuthoritySignatures and the within-set floor
// (authoritySignatures.go), certificateWindow and verifyCertificate
// (certificateContract.go).
//
// Independent model (Part A L1129-1131/L1167-1189 as restated in the
// component contract, AR-05 L1692): a roster of n >= 5 distinct members with
// threshold t where ceil(3n/5) <= t <= n; at least t signatures with exactly
// one strictly increasing in-roster index each; EVERY supplied signature must
// verify under the indexed member over the bounded digest; the scheme is
// exactly ED25519_M_OF_N. The model's signatures are made with the Go standard
// library, not with the verifier's signer. The certificate window is inclusive
// at both ends, never inverted and never longer than the class lifetime.

type sp269QuorumKey struct {
	public  []byte
	private stded25519.PrivateKey
}

func sp269QuorumKeys(s *sp269Stream, count int) []sp269QuorumKey {
	keys := make([]sp269QuorumKey, count)
	for i := range keys {
		seed := make([]byte, stded25519.SeedSize)
		for j := range seed {
			seed[j] = s.next()
		}
		seed[0] = byte(i) // distinct even for an exhausted stream
		private := stded25519.NewKeyFromSeed(seed)
		keys[i] = sp269QuorumKey{public: []byte(private.Public().(stded25519.PublicKey)), private: private}
	}
	return keys
}

// sp269CeilThreeFifths is the independent big-integer floor.
func sp269CeilThreeFifths(n uint64) uint64 {
	v := new(big.Int).Mul(new(big.Int).SetUint64(n), big.NewInt(3))
	v.Add(v, big.NewInt(4))
	v.Quo(v, big.NewInt(5))
	return v.Uint64()
}

// sp269Pick draws a perturbation choice; in a clean step it always returns
// n, which selects no perturbation.
func sp269Pick(s *sp269Stream, clean bool, n int) int {
	if clean {
		return n
	}
	return s.intn(n)
}

func sp269RunQuorum(data []byte, stats sp269Stats) error {
	s := &sp269Stream{data: data}
	keys := sp269QuorumKeys(s, 14)
	for step := 0; !s.exhausted(); step++ {
		// The floor itself over the whole uint64 domain, boundaries first.
		var n64 uint64
		switch s.intn(4) {
		case 0:
			n64 = uint64(s.intn(16))
		case 1:
			n64 = ^uint64(0) - uint64(s.intn(8))
		default:
			n64 = s.u64()
		}
		min, err := minimumProgrammeAuthorityThreshold(n64)
		if (n64 < 5) != (err != nil) || err == nil && min != sp269CeilThreeFifths(n64) {
			return fmt.Errorf("step %d: floor(%d) = %d, %v; model %d", step, n64, min, err, sp269CeilThreeFifths(n64))
		}

		// Half of the steps are clean: only the roster size and threshold vary,
		// so lawful quorums are exercised as densely as hostile ones.
		clean := s.bool()
		n := s.intn(13)
		members := make([][]byte, n)
		owner := make([]int, n)
		for i := range members {
			owner[i] = i
			members[i] = keys[i].public
		}
		validRoster := true
		switch sp269Pick(s, clean, 10) {
		case 0:
			if n >= 2 {
				j := 1 + s.intn(n-1)
				members[j], owner[j] = members[0], 0
				validRoster = false
			}
		case 1:
			if n >= 1 {
				members[n-1] = members[n-1][:31]
				validRoster = false
			}
		}
		minT := uint64(0)
		if n >= 5 {
			minT = sp269CeilThreeFifths(uint64(n))
		}
		threshold := uint64(n)
		switch s.intn(5) {
		case 0:
			threshold = minT
		case 1:
			threshold = minT - 1
		case 2:
			threshold = uint64(n) + 1
		case 3:
			threshold = uint64(s.intn(n + 2))
		}
		maxMembers := uint64(12)
		if sp269Pick(s, clean, 8) == 0 {
			maxMembers = uint64(n) - 1
		}
		scheme := "ED25519_M_OF_N"
		if sp269Pick(s, clean, 16) == 0 {
			scheme = "ED25519_M_OF_N "
		}
		digest := make([]byte, 1+s.intn(64))
		for i := range digest {
			digest[i] = s.next()
		}
		maxDigest := uint64(64)
		if sp269Pick(s, clean, 12) == 0 {
			digest = nil
		}
		if sp269Pick(s, clean, 12) == 0 {
			maxDigest = uint64(len(digest)) - 1
		}
		// Signer selection: an increasing subset, then optional disorder.
		var indices []uint64
		for i := 0; i < n; i++ {
			if clean || s.intn(4) != 0 {
				indices = append(indices, uint64(i))
			}
		}
		ordered := true
		switch sp269Pick(s, clean, 10) {
		case 0:
			if len(indices) >= 2 {
				indices[0], indices[1] = indices[1], indices[0]
				ordered = false
			}
		case 1:
			if len(indices) >= 1 {
				indices = append(indices, indices[len(indices)-1])
				ordered = false
			}
		case 2:
			indices = append(indices, uint64(n+s.intn(3)))
			ordered = false
		}
		signatures := make([][]byte, len(indices))
		allValid := true
		for i, index := range indices {
			signer := keys[(int(index)+13)%14] // a key outside the roster for an out-of-range index
			if int(index) < n {
				signer = keys[owner[index]]
			}
			signatures[i] = stded25519.Sign(signer.private, digest)
			switch sp269Pick(s, clean, 24) {
			case 0:
				signatures[i][s.intn(len(signatures[i]))] ^= 1 << uint(s.intn(8))
				allValid = false
			case 1:
				signatures[i] = stded25519.Sign(keys[13].private, digest)
				allValid = false
			case 2:
				signatures[i] = signatures[i][:63]
				allValid = false
			case 3:
				signatures[i] = stded25519.Sign(signer.private, append([]byte{1}, digest...))
				allValid = false
			}
		}
		if sp269Pick(s, clean, 16) == 0 && len(signatures) > 0 {
			signatures = signatures[:len(signatures)-1]
		}
		accept := scheme == "ED25519_M_OF_N" && uint64(n) <= maxMembers && n >= 5 && threshold >= minT && threshold <= uint64(n) &&
			len(digest) > 0 && uint64(len(digest)) <= maxDigest && len(indices) == len(signatures) &&
			uint64(len(signatures)) >= threshold && validRoster && ordered && allValid
		err = verifyProgrammeAuthoritySignatures(scheme, threshold, members, indices, signatures, digest, maxMembers, maxDigest)
		if accept != (err == nil) {
			return fmt.Errorf("step %d: n %d t %d signers %v roster %v ordered %v sigs-valid %v maxMembers %d digest %d/%d scheme %q: accepted=%v model=%v err=%v",
				step, n, threshold, indices, validRoster, ordered, allValid, maxMembers, len(digest), maxDigest, scheme, err == nil, accept, err)
		}
		stats.add(fmt.Sprintf("quorum/accept=%v", accept))
		if err != nil && !errors.Is(err, errInvalidAuthoritySignatures) {
			return fmt.Errorf("step %d: refusal is not errInvalidAuthoritySignatures: %v", step, err)
		}

		// Certificate window, inclusive at both ends.
		at, notBefore := HeaderMilliseconds(s.intn(300)), HeaderMilliseconds(s.intn(300))
		until := notBefore + HeaderMilliseconds(s.intn(120)) - 20
		lifetime := HeaderMilliseconds(s.intn(100))
		wantWindow := lifetime > 0 && until >= notBefore && until-notBefore <= lifetime && at >= notBefore && at <= until
		stats.add(fmt.Sprintf("window/accept=%v", wantWindow))
		if got := certificateWindow(at, notBefore, until, lifetime) == nil; got != wantWindow {
			return fmt.Errorf("step %d: window at %d [%d,%d] lifetime %d: accepted=%v model=%v", step, at, notBefore, until, lifetime, got, wantWindow)
		}
	}
	return nil
}

// TestQualSP269QuorumCampaign is the recorded seeded budget of campaign C2.
func TestQualSP269QuorumCampaign(t *testing.T) {
	seeds, stream := sp269Budget(128, 4096)
	sp269Campaign(t, "quorum", seeds, stream, sp269RunQuorum)
}

// FuzzSP269AuthorityQuorum is the coverage-guided form of campaign C2.
func FuzzSP269AuthorityQuorum(f *testing.F) {
	for seed := 0; seed < 8; seed++ {
		f.Add(sp269SeedStream("quorum", uint64(seed), 1024))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if err := sp269RunQuorum(data, nil); err != nil {
			t.Fatal(err)
		}
	})
}

// TestQualSP269CertificateCampaign drives the real certificate verifier with
// the native hook as time source over a real store (the SP2-78 bench). Each
// step presents a body that may differ from the consumer's expectation in one
// bound field, may carry a non-canonical encoding, a different authority set
// binding, a time outside its window or a defective signature list. The model
// accepts exactly the canonical encoding of the expectation, under the
// resolved set, inside the window, with a valid 3-of-5 quorum. No step writes.
func TestQualSP269CertificateCampaign(t *testing.T) {
	t.Run("stale resolved set hash", func(t *testing.T) {
		b := qualSP278New(t)
		defer func() {
			if b.end != nil {
				b.end()
			}
		}()
		expected := b.body()
		raw, err := encodeCertificateBody(b.codec, expected)
		require.NoError(t, err)
		indices, signatures := b.sign(raw, 0, 2, 4)
		b.at(120)
		verify := func(set scopedAuthoritySet) error {
			return b.unchanged(func() error {
				return verifyCertificate(b.codec, b.hook, expected, raw, set, indices, signatures, b.limits)
			})
		}
		require.NoError(t, verify(b.set), "the exact resolved set accepts the certificate")
		stale := b.set
		stale.hash = []byte("stale authority set hash")
		require.ErrorIs(t, verify(stale), errCertificate, "a stale resolved set hash refuses the same valid certificate")
	})
	seeds, stream := sp269Budget(16, 2048)
	for seed := 0; seed < seeds; seed++ {
		data := sp269SeedStream("certificate", uint64(seed), stream)
		t.Run(fmt.Sprintf("seed-%d", seed), func(t *testing.T) { sp269RunCertificate(t, data) })
	}
}

func sp269RunCertificate(t *testing.T, data []byte) {
	s := &sp269Stream{data: data}
	b := qualSP278New(t)
	defer func() {
		if b.end != nil {
			b.end()
		}
	}()
	trace := &sp269Trace{}
	stats := sp269Stats{}
	defer func() { t.Logf("outcomes: %s", stats) }()
	for step := 0; !s.exhausted(); step++ {
		expected := b.body()
		expected.notBefore = HeaderMilliseconds(100 + s.intn(50))
		expected.until = expected.notBefore + HeaderMilliseconds(s.intn(80))
		presented := expected
		bindsExpectation := true
		clean := s.bool()
		switch sp269Pick(s, clean, 14) {
		case 0:
			presented.network = []byte("another network")
		case 1:
			presented.operation = []byte("DRWA/OTHER_OPERATION/experimental1")
		case 2:
			presented.version = 2
		case 3:
			presented.purpose = []byte("OTHER_PURPOSE")
		case 4:
			presented.subjects = [][]byte{[]byte("subject one")}
		case 5:
			presented.payload = []byte("other payload digest")
		case 6:
			presented.nonce = []byte{0, 0, 0, 0, 0, 0, 0, 8}
		case 7:
			presented.setVersion = 3
		default:
			bindsExpectation = false
		}
		changed := bindsExpectation
		raw, err := encodeCertificateBody(b.codec, presented)
		require.NoError(t, err)
		nonCanonical := false
		if sp269Pick(s, clean, 12) == 0 {
			raw = append(raw, 0)
			nonCanonical = true
		}
		set := b.set
		setBound := true
		if sp269Pick(s, clean, 12) == 0 {
			set.version++
			setBound = false
		}
		at := uint64(80 + s.intn(170))
		b.at(at)
		// Signatures over the presented bytes.
		var signers []uint64
		for i := uint64(0); i < 5; i++ {
			if s.intn(3) != 0 {
				signers = append(signers, i)
			}
		}
		indices, signatures := b.sign(raw, signers...)
		sigsValid := true
		if sp269Pick(s, clean, 10) == 0 && len(signatures) > 0 {
			signatures[0] = append([]byte(nil), signatures[0]...)
			signatures[0][0] ^= 0x80
			sigsValid = false
		}
		lifetime := b.limits.lifetime
		window := HeaderMilliseconds(at) >= presented.notBefore && HeaderMilliseconds(at) <= presented.until &&
			presented.until-presented.notBefore <= lifetime
		accept := !changed && !nonCanonical && setBound && window && sigsValid && len(indices) >= 3
		trace.add("step %d changed %v noncanonical %v set %v at %d window [%d,%d] signers %v sigs %v -> model %v",
			step, changed, nonCanonical, setBound, at, presented.notBefore, presented.until, signers, sigsValid, accept)
		stats.add(fmt.Sprintf("certificate/accept=%v", accept))
		err = b.unchanged(func() error {
			return verifyCertificate(b.codec, b.hook, expected, raw, set, indices, signatures, b.limits)
		})
		require.Equal(t, accept, err == nil, "certificate campaign counterexample:\n%s\nerr=%v", trace, err)
	}
}

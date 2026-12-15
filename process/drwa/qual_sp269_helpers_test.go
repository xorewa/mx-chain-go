package drwa

import (
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// SP2-69 (UQ-08) campaign plumbing. Every campaign is driven by one byte
// stream. The seeded property driver derives the stream from a fixed PCG seed;
// the native Go fuzz target receives it from the fuzzing engine. The same
// stream always gives the same operation sequence, so a failing stream is its
// own reproduction: it is retained as a go-fuzz corpus file under
// testdata/fuzz/<target>/ and replays under plain `go test`.
//
// The expected outcome of every operation is computed by an independent
// reference model written in the campaign file from the approved contract of
// the component, never by calling the component under test.

// sp269Stream yields bounded choices from a byte stream. An exhausted stream
// yields zeros, so every prefix of a stream is itself a valid stream.
type sp269Stream struct {
	data []byte
	pos  int
}

func (s *sp269Stream) next() byte {
	if s.pos >= len(s.data) {
		s.pos++
		return 0
	}
	b := s.data[s.pos]
	s.pos++
	return b
}

func (s *sp269Stream) exhausted() bool { return s.pos >= len(s.data) }

// intn returns a value in [0, n) for 0 < n <= 65536.
func (s *sp269Stream) intn(n int) int {
	if n <= 1 {
		return 0
	}
	v := uint32(s.next())<<8 | uint32(s.next())
	return int(v % uint32(n))
}

func (s *sp269Stream) bool() bool { return s.next()&1 == 1 }

func (s *sp269Stream) u64() uint64 {
	var b [8]byte
	for i := range b {
		b[i] = s.next()
	}
	return binary.BigEndian.Uint64(b[:])
}

// sp269SeedStream is the deterministic stream of one retained seed.
func sp269SeedStream(campaign string, seed uint64, length int) []byte {
	var tag uint64
	for _, c := range campaign {
		tag = tag*131 + uint64(c)
	}
	r := rand.New(rand.NewPCG(seed, tag))
	out := make([]byte, length)
	for i := range out {
		out[i] = byte(r.Uint32())
	}
	return out
}

// sp269Budget is the recorded per-campaign budget: the number of seeds and
// the stream length per seed. SP269_SEEDS/SP269_STREAM override it only for an
// explicitly recorded sustained run; the defaults are the CI budget.
func sp269Budget(defaultSeeds, defaultStream int) (int, int) {
	seeds, stream := defaultSeeds, defaultStream
	if v, err := strconv.Atoi(os.Getenv("SP269_SEEDS")); err == nil && v > 0 {
		seeds = v
	}
	if v, err := strconv.Atoi(os.Getenv("SP269_STREAM")); err == nil && v > 0 {
		stream = v
	}
	return seeds, stream
}

// sp269Corpus renders a stream as a go-fuzz v1 corpus file for a target whose
// only argument is []byte.
func sp269Corpus(data []byte) string {
	return "go test fuzz v1\n[]byte(" + strconv.Quote(string(data)) + ")\n"
}

// sp269Trace records the operations of one run for the counterexample report.
type sp269Trace struct{ lines []string }

func (t *sp269Trace) add(format string, args ...any) {
	t.lines = append(t.lines, fmt.Sprintf(format, args...))
}

// String shows the last 40 operations; the full sequence is reproduced by
// the stream itself.
func (t *sp269Trace) String() string {
	lines := t.lines
	if len(lines) > 40 {
		lines = append([]string{fmt.Sprintf("... %d earlier operations", len(lines)-40)}, lines[len(lines)-40:]...)
	}
	return strings.Join(lines, "\n")
}

// sp269Shrink returns the shortest prefix of data on which run still fails.
// Prefixes are valid streams, so the shortest failing prefix is a minimised
// reproduction of the first violated property.
func sp269Shrink(data []byte, run func([]byte) error) []byte {
	lo, hi := 0, len(data)
	for lo < hi {
		mid := (lo + hi) / 2
		if run(data[:mid]) != nil {
			hi = mid
		} else {
			lo = mid + 1
		}
	}
	return data[:hi]
}

// sp269Stats counts the outcomes a campaign exercised, so a run that only
// ever refuses (or only ever accepts) is visible in the retained log.
type sp269Stats map[string]int

func (s sp269Stats) add(key string) {
	if s != nil {
		s[key]++
	}
}

func (s sp269Stats) String() string {
	keys := make([]string, 0, len(s))
	for k := range s {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = fmt.Sprintf("%s=%d", k, s[k])
	}
	return strings.Join(parts, " ")
}

// sp269Campaign runs a pure (fixture-free) campaign over its retained seeds.
// On the first violation it shrinks the stream, prints the reproducing
// corpus file and fails.
func sp269Campaign(t *testing.T, name string, seeds, stream int, run func([]byte, sp269Stats) error) {
	t.Helper()
	stats := sp269Stats{}
	quiet := func(data []byte) error { return run(data, nil) }
	for seed := 0; seed < seeds; seed++ {
		data := sp269SeedStream(name, uint64(seed), stream)
		if err := run(data, stats); err != nil {
			min := sp269Shrink(data, quiet)
			t.Fatalf("%s seed %d: %v\nminimised counterexample (%d bytes), corpus file:\n%s\nminimised failure: %v",
				name, seed, err, len(min), sp269Corpus(min), quiet(min))
		}
	}
	t.Logf("%s: %d seeds x %d stream bytes, no counterexample; outcomes: %s", name, seeds, stream, stats)
}

// sp269FuzzSeeds names each fuzz target's retained seed streams: the campaign
// name, the number of seeds and the stream length, as in its f.Add calls.
var sp269FuzzSeeds = []struct {
	target, campaign string
	seeds, length    int
}{
	{"FuzzSP269SupplyAccounting", "supply", 8, 512},
	{"FuzzSP269AuthorityQuorum", "quorum", 8, 1024},
	{"FuzzSP269CarrierFunding", "carrier-funding", 4, 512},
	{"FuzzSP269RollbackContainment", "rollback-fault", 4, 512},
	{"FuzzSP269FinalityExactlyOnce", "finality-exactly-once", 4, 256},
}

// TestQualSP269WriteSeedCorpus materialises the retained seed streams as
// corpus files under testdata/fuzz, so that each seed replays under plain
// `go test` as a regression. It writes only when SP269_WRITE_CORPUS=1 and
// otherwise checks that every retained seed file is present and exact.
func TestQualSP269WriteSeedCorpus(t *testing.T) {
	write := os.Getenv("SP269_WRITE_CORPUS") == "1"
	for _, f := range sp269FuzzSeeds {
		dir := filepath.Join("testdata", "fuzz", f.target)
		for seed := 0; seed < f.seeds; seed++ {
			path := filepath.Join(dir, fmt.Sprintf("sp269-seed-%02d", seed))
			want := sp269Corpus(sp269SeedStream(f.campaign, uint64(seed), f.length))
			if write {
				if err := os.MkdirAll(dir, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(want), 0o644); err != nil {
					t.Fatal(err)
				}
				continue
			}
			got, err := os.ReadFile(path)
			if err != nil || string(got) != want {
				t.Fatalf("retained seed %s missing or changed", path)
			}
		}
	}
}

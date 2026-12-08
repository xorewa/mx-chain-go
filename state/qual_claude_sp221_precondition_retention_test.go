package state_test

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"sync/atomic"
	"testing"

	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/storage"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// SP2-21 reproducer (Claude producer, 8 Dec): RevertToSnapshot's precondition
// rejection (ErrSnapshotValueOutOfBounds) against restoration outcomes, on an
// ordinary store and on a store whose rollback status is enforced. Inert
// in-memory fixtures only.
//
// The ordinary section below uses only API that exists at the upstream
// baseline 5123176d1f; the same section was run there and its transcript is
// qualClaudeSP221UpstreamTranscript.

type qualClaudeSP221FailingStorer struct {
	storage.Storer
	fail *atomic.Bool
}

var errQualClaudeSP221Storage = errors.New("qual claude sp221 storage unavailable")

func (s *qualClaudeSP221FailingStorer) Get(key []byte) ([]byte, error) {
	if s.fail.Load() {
		return nil, errQualClaudeSP221Storage
	}
	return s.Storer.Get(key)
}

type qualClaudeSP221FailingEntry struct {
	err   error
	calls int
}

func (e *qualClaudeSP221FailingEntry) Revert() (vmcommon.AccountHandler, error) {
	e.calls++
	return nil, e.err
}

func (e *qualClaudeSP221FailingEntry) IsInterfaceNil() bool { return e == nil }

var (
	qualClaudeSP221Address  = bytes.Repeat([]byte{7}, 32)
	errQualClaudeSP221Entry = errors.New("qual claude sp221 journal entry revert failure")
)

func qualClaudeSP221Credit(t *testing.T, adb *state.AccountsDB, value int64) {
	t.Helper()
	account, err := adb.LoadAccount(qualClaudeSP221Address)
	require.NoError(t, err)
	require.NoError(t, account.(state.UserAccountHandler).AddToBalance(big.NewInt(value)))
	require.NoError(t, adb.SaveAccount(account))
}

func qualClaudeSP221Balance(t *testing.T, adb *state.AccountsDB) string {
	t.Helper()
	account, err := adb.LoadAccount(qualClaudeSP221Address)
	require.NoError(t, err)
	return account.(state.UserAccountHandler).GetBalance().String()
}

func qualClaudeSP221Root(adb *state.AccountsDB) string {
	root, err := adb.RootHash()
	if err != nil {
		return "error:" + err.Error()
	}
	return hex.EncodeToString(root)
}

func qualClaudeSP221Err(err error) string {
	if err == nil {
		return "<nil>"
	}
	return err.Error()
}

// qualClaudeSP221Store returns a store with balance 10 committed and an
// uncommitted credit of 2 in its journal.
func qualClaudeSP221Store(t *testing.T) (*state.AccountsDB, *atomic.Bool) {
	t.Helper()
	fail := &atomic.Bool{}
	storer := &qualClaudeSP221FailingStorer{Storer: testscommon.CreateMemUnit(), fail: fail}
	adb := integrationtests.CreateAccountsDB(storer, &enableEpochsHandlerMock.EnableEpochsHandlerStub{})
	qualClaudeSP221Credit(t, adb, 10)
	_, err := adb.Commit()
	require.NoError(t, err)
	qualClaudeSP221Credit(t, adb, 2)
	require.NotZero(t, adb.JournalLen())
	return adb, fail
}

// qualClaudeSP221OrdinaryCase runs one revert on a store built by
// qualClaudeSP221Store, then a later credit of 7 and a commit. It returns the
// observable transcript. prepare may add DRWA-only setup; it is nil in the
// upstream comparison.
func qualClaudeSP221OrdinaryCase(t *testing.T, name string, prepare func(*state.AccountsDB)) []string {
	t.Helper()
	adb, fail := qualClaudeSP221Store(t)
	if prepare != nil {
		prepare(adb)
	}
	lines := []string{}
	add := func(format string, args ...interface{}) {
		lines = append(lines, name+" "+fmt.Sprintf(format, args...))
	}
	before := adb.JournalLen()
	var err error
	switch name {
	case "oob-high":
		err = adb.RevertToSnapshot(before + 1)
	case "oob-negative":
		err = adb.RevertToSnapshot(-1)
	case "entry-failure":
		snapshot := before
		qualClaudeSP221Credit(t, adb, 3)
		adb.Journalize(&qualClaudeSP221FailingEntry{err: errQualClaudeSP221Entry})
		before = adb.JournalLen()
		err = adb.RevertToSnapshot(snapshot)
	case "recreate-failure":
		fail.Store(true)
		err = adb.RevertToSnapshot(0)
		fail.Store(false)
	default:
		t.Fatalf("unknown case %s", name)
	}
	add("revert-error=%s", qualClaudeSP221Err(err))
	add("journal-before=%d journal-after=%d", before, adb.JournalLen())
	add("balance-after-revert=%s", qualClaudeSP221Balance(t, adb))
	add("root-after-revert=%s", qualClaudeSP221Root(adb))
	qualClaudeSP221Credit(t, adb, 7)
	committed, commitErr := adb.Commit()
	add("later-commit-error=%s root=%s", qualClaudeSP221Err(commitErr), hex.EncodeToString(committed))
	add("balance-after-commit=%s", qualClaudeSP221Balance(t, adb))
	return lines
}

var qualClaudeSP221OrdinaryCases = []string{"oob-high", "oob-negative", "entry-failure", "recreate-failure"}

// TestQualClaudeSP221OrdinaryStoreMatchesUpstream - (b): on an ordinary store
// (rollback status never enforced) every case gives the transcript the
// upstream baseline gives: error, journal, balance, live root and a later
// SaveAccount+Commit root.
func TestQualClaudeSP221OrdinaryStoreMatchesUpstream(t *testing.T) {
	var transcript []string
	for _, name := range qualClaudeSP221OrdinaryCases {
		transcript = append(transcript, qualClaudeSP221OrdinaryCase(t, name, nil)...)
	}
	for _, line := range transcript {
		t.Log("TRANSCRIPT " + line)
	}
	require.Equal(t, qualClaudeSP221UpstreamTranscript, transcript)
}

// --- DRWA-only section: uses API that does not exist at 5123176d1f. ---

// qualClaudeSP221UpstreamTranscript was recorded by running the ordinary
// section above unchanged at 5123176d1f (evidence upstream-ordinary.out).
var qualClaudeSP221UpstreamTranscript = []string{
	"oob-high revert-error=snapshot value out of bounds",
	"oob-high journal-before=1 journal-after=1",
	"oob-high balance-after-revert=12",
	"oob-high root-after-revert=0afd6394a3d6524ecf965faf02a56e299cac13b10d966da26f3f44344fc72770",
	"oob-high later-commit-error=<nil> root=e274e371860d92d0f8380938a0754b8446d0287266a1d9ee44ebf37540ca35b5",
	"oob-high balance-after-commit=19",
	"oob-negative revert-error=snapshot value out of bounds",
	"oob-negative journal-before=1 journal-after=1",
	"oob-negative balance-after-revert=12",
	"oob-negative root-after-revert=0afd6394a3d6524ecf965faf02a56e299cac13b10d966da26f3f44344fc72770",
	"oob-negative later-commit-error=<nil> root=e274e371860d92d0f8380938a0754b8446d0287266a1d9ee44ebf37540ca35b5",
	"oob-negative balance-after-commit=19",
	"entry-failure revert-error=qual claude sp221 journal entry revert failure",
	"entry-failure journal-before=3 journal-after=3",
	"entry-failure balance-after-revert=15",
	"entry-failure root-after-revert=4fa1910c460f3d25d5d1c0d27703f8a6a0fbf22735b7f0d839d54c601c439086",
	"entry-failure later-commit-error=<nil> root=4c080f664a0167d3ec4779aca683464e0c6343ab0983d46d0e98507d5b2f41ab",
	"entry-failure balance-after-commit=22",
	"recreate-failure revert-error=getNodeFromDB error: key not found for key d52acdf02fe43ad6e9440419068b2d5550cd753f6037e35dec2b78cc8f35c79c",
	"recreate-failure journal-before=1 journal-after=0",
	"recreate-failure balance-after-revert=12",
	"recreate-failure root-after-revert=0afd6394a3d6524ecf965faf02a56e299cac13b10d966da26f3f44344fc72770",
	"recreate-failure later-commit-error=<nil> root=e274e371860d92d0f8380938a0754b8446d0287266a1d9ee44ebf37540ca35b5",
	"recreate-failure balance-after-commit=19",
}

// TestQualClaudeSP221EnforcedPreconditionRejection - (a): on an enforced
// store, an out-of-bounds snapshot is rejected with the native error and
// touches no account state. Whether the rejection is retained as a rollback
// failure, and whether the next commit is refused, is recorded as OBSERVED.
func TestQualClaudeSP221EnforcedPreconditionRejection(t *testing.T) {
	for _, name := range []string{"oob-high", "oob-negative"} {
		t.Run(name, func(t *testing.T) {
			adb, _ := qualClaudeSP221Store(t)
			adb.EnforceRollbackFailure()
			var applied, reverted, invalidated int
			account, err := adb.LoadAccount(bytes.Repeat([]byte{8}, 32))
			require.NoError(t, err)
			require.NoError(t, adb.SaveAccountWithJournalEffect(account, state.AccountJournalEffect{
				Apply:      func() { applied++ },
				Revert:     func() { reverted++ },
				Invalidate: func() { invalidated++ },
			}))
			require.Equal(t, 1, applied)

			before := adb.JournalLen()
			rootBefore := qualClaudeSP221Root(adb)
			snapshot := before + 1
			if name == "oob-negative" {
				snapshot = -1
			}
			require.Same(t, state.ErrSnapshotValueOutOfBounds, adb.RevertToSnapshot(snapshot), "native error value")
			require.Equal(t, before, adb.JournalLen(), "no journal entry touched")
			require.Equal(t, "12", qualClaudeSP221Balance(t, adb), "no account state touched")
			require.Equal(t, rootBefore, qualClaudeSP221Root(adb), "live root unchanged")
			require.Zero(t, reverted)

			status := adb.RollbackFailure()
			committed, commitErr := adb.Commit()
			t.Logf("OBSERVED %s latched=%t status=%s", name, status != nil, qualClaudeSP221Err(status))
			t.Logf("OBSERVED %s journal-effect invalidated=%d reverted=%d", name, invalidated, reverted)
			t.Logf("OBSERVED %s next-commit-error=%s root=%s", name, qualClaudeSP221Err(commitErr), hex.EncodeToString(committed))
		})
	}
}

// TestQualClaudeSP221OrdinaryJournalEffects - (b): journal effects on an
// ordinary store. Upstream has no journal effects; the only production writer
// (process/drwa/shardRegistry.go) exists only on a DRWA deployment, whose
// processing stores are all enforced. Recorded as OBSERVED.
func TestQualClaudeSP221OrdinaryJournalEffects(t *testing.T) {
	for _, name := range qualClaudeSP221OrdinaryCases {
		t.Run(name, func(t *testing.T) {
			var applied, reverted, invalidated int
			lines := qualClaudeSP221OrdinaryCase(t, name, func(adb *state.AccountsDB) {
				account, err := adb.LoadAccount(bytes.Repeat([]byte{8}, 32))
				require.NoError(t, err)
				require.NoError(t, adb.SaveAccountWithJournalEffect(account, state.AccountJournalEffect{
					Apply:      func() { applied++ },
					Revert:     func() { reverted++ },
					Invalidate: func() { invalidated++ },
				}))
			})
			for _, line := range lines {
				t.Log("WITH-EFFECT " + line)
			}
			t.Logf("OBSERVED %s ordinary journal-effect applied=%d invalidated=%d reverted=%d", name, applied, invalidated, reverted)
		})
	}
}

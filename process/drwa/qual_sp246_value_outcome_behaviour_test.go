package drwa

import (
	"bytes"
	"testing"

	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// SP2-46 (tracker L86; Plan L501, L563; Part A L6280, F.2 L11042, F.5 D18
// L11156). The host is the existing valueCompletionFixture: a TEST-SCOPED
// source-holder owner over the real native store, whose sentinel records one
// completed application, not transferred value. Route labels are fixture
// prices (sp279Old), not selected wire forms or tariffs.

// sp246CountingHost counts every Apply the completion component asks for.
type sp246CountingHost struct {
	*valueCompletionFixture
	applies int
}

func (h *sp246CountingHost) Apply(i valueEffectIdentity, evidence []byte, gas uint64) (*vmcommon.VMOutput, error) {
	h.applies++
	return h.valueCompletionFixture.Apply(i, evidence, gas)
}

func sp246Complete(t *testing.T, w *sp279World, effects *OpenEffects, host valueCompletionHost, i valueEffectIdentity, evidence []byte, provided uint64) error {
	t.Helper()
	b, err := NewRollbackContainment(w.store)
	require.NoError(t, err)
	v, err := newValueEffectCompletion(b, w.funding, effects, host)
	require.NoError(t, err)
	err = b.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		out, e := v.complete(op, i, evidence, provided)
		if e != nil || out == nil {
			return nil, e
		}
		return []*vmcommon.VMOutput{out}, nil
	})
	if err != nil {
		return err
	}
	_, _, err = b.Commit()
	return err
}

// sp246Pending checks the truthful pending state: the retained funding record
// is byte-identical to the admitted one apart from the redrive count, no leg
// has an outcome, the typed OpenEffect and its accumulator member are held,
// and no value outcome exists.
func sp246Pending(t *testing.T, w *sp279World, effects *OpenEffects, f *valueCompletionFixture, admitted []byte, redrives uint64, label string) {
	t.Helper()
	i := f.identity
	s, err := w.funding.Read(i.class, i.effect)
	require.NoError(t, err, label)
	require.NotNil(t, s, label)
	require.Equal(t, CarrierOpen, s.Phase, label)
	require.False(t, s.HasOutcome(0), label)
	require.Equal(t, redrives, s.Redrives, label)
	require.Equal(t, sp279Old, s.Price, label)
	if redrives == 0 {
		_, _, _, raw, err := w.funding.load(i.class, i.effect)
		require.NoError(t, err)
		require.Equal(t, admitted, raw, label+": funding retained byte for byte")
	}
	count, _, err := effects.Read(i.token)
	require.NoError(t, err)
	require.EqualValues(t, 1, count, label)
	key, _, err := effects.member(i.token, i.effect, i.commitment)
	require.NoError(t, err)
	held, err := f.read(key)
	require.NoError(t, err)
	require.Equal(t, i.commitment, held, label)
	open, err := f.read(fixtureOpenKey)
	require.NoError(t, err)
	require.Equal(t, i.commitment, open, label)
	result, err := f.read(fixtureResultKey)
	require.NoError(t, err)
	require.Empty(t, result, label+": no value outcome before completion")
}

// sp246Terminal checks the one completed outcome.
func sp246Terminal(t *testing.T, w *sp279World, effects *OpenEffects, f *valueCompletionFixture, redrives uint64) {
	t.Helper()
	i := f.identity
	s, err := w.funding.Read(i.class, i.effect)
	require.NoError(t, err)
	require.Equal(t, CarrierTerminal, s.Phase)
	require.True(t, s.HasOutcome(0))
	require.Equal(t, redrives, s.Redrives)
	require.Equal(t, sp279Old, s.Price)
	count, _, err := effects.Read(i.token)
	require.NoError(t, err)
	require.Zero(t, count)
	key, _, err := effects.member(i.token, i.effect, i.commitment)
	require.NoError(t, err)
	held, err := f.read(key)
	require.NoError(t, err)
	require.Empty(t, held)
	open, err := f.read(fixtureOpenKey)
	require.NoError(t, err)
	require.Empty(t, open)
	result, err := f.read(fixtureResultKey)
	require.NoError(t, err)
	require.Equal(t, f.canonical, result)
}

// Case 5 (first-application failure, D18): every first-application failure
// of each carrier route and each outcome kind leaves no value outcome, the
// funding retained byte for byte and the effect pending, also after a
// reopen; the later completion gives exactly one outcome and a replay asks
// for no second application.
func TestQualSP246FirstApplicationFailureOneOutcome(t *testing.T) {
	for _, route := range []string{"ESDTTransfer", "ESDTNFTTransfer", "MultiESDTNFTTransfer", "DRWAAuthorizedTransfer", "DRWAAdministrativeTransfer"} {
		for _, outcome := range []string{"settled", "refunded"} {
			t.Run(route+"/"+outcome, func(t *testing.T) {
				w, effects, f := valueCompletionWorld(t, route, outcome)
				host := &sp246CountingHost{valueCompletionFixture: f}
				_, _, _, admitted, err := w.funding.load(route, f.identity.effect)
				require.NoError(t, err)
				require.NotEmpty(t, admitted)
				for _, fail := range []string{"verify", "read", "before", "after", "non-ok", "nil", "still-open", "read-after"} {
					f.fail = fail
					root := w.root()
					require.Error(t, sp246Complete(t, w, effects, host, f.identity, f.canonical, sp279Old.Completion), fail)
					require.Equal(t, root, w.root(), fail)
					require.Zero(t, w.store.JournalLen(), fail)
					sp246Pending(t, w, effects, f, admitted, 0, fail)
					w.restart()
					sp246Pending(t, w, effects, f, admitted, 0, fail+" after reopen")
				}
				f.fail = ""
				before := host.applies
				require.NoError(t, sp246Complete(t, w, effects, host, f.identity, f.canonical, sp279Old.Completion))
				require.Equal(t, before+1, host.applies)
				w.restart()
				sp246Terminal(t, w, effects, f, 0)
				terminal := w.root()
				for range 2 {
					require.NoError(t, sp246Complete(t, w, effects, host, f.identity, f.canonical, sp279Old.Completion))
					require.Equal(t, before+1, host.applies, "a replay asks for no second application")
					require.Equal(t, terminal, w.root())
					w.restart()
				}
				sp246Terminal(t, w, effects, f, 0)
			})
		}
	}
}

// Case 6 (funded restoration, D18 / Part A L6280): while the prerequisite is
// absent the effect stays truthfully pending across reopens; a funded
// redrive at the retained price keeps it pending; the restored completion
// happens exactly once; afterwards no completion, outcome, redrive or
// re-admission produces a second outcome or loses the first.
func TestQualSP246FundedRestorationExactlyOnce(t *testing.T) {
	route := "DRWAAuthorizedTransfer"
	w, effects, f := valueCompletionWorld(t, route, "settled")
	host := &sp246CountingHost{valueCompletionFixture: f}
	i := f.identity
	_, _, _, admitted, err := w.funding.load(route, i.effect)
	require.NoError(t, err)

	// First application: the prerequisite is absent.
	f.fail = "before"
	require.Error(t, sp246Complete(t, w, effects, host, i, f.canonical, sp279Old.Completion))
	sp246Pending(t, w, effects, f, admitted, 0, "prerequisite absent")
	for range 2 {
		w.block.epoch += 1000
		w.restart()
		sp246Pending(t, w, effects, f, admitted, 0, "pending after reopen, no timer released it")
	}
	f.fail = "read"
	require.Error(t, sp246Complete(t, w, effects, host, i, f.canonical, sp279Old.Completion))
	sp246Pending(t, w, effects, f, admitted, 0, "prerequisite still unreadable")

	// A later schedule prices new admissions only; the redrive uses the
	// retained entries and is paid in full by its operation.
	w.notifier.change(sp279Schedule(map[string]CarrierPrice{route: sp279New}))
	w.restart()
	cost := sp279Old.Source + sp279Leg(sp279Old)
	redrive := func(available uint64) func() error {
		return func() error { _, e := w.funding.Redrive(route, i.effect, 0, available); return e }
	}
	w.unchanged("underfunded redrive", ErrCarrierUnderfunded, redrive(cost-1))
	reservation, err := w.funding.Redrive(route, i.effect, 0, cost)
	require.NoError(t, err)
	require.Equal(t, sp279Old, reservation.Price)
	require.Equal(t, cost, reservation.Total)
	sp246Pending(t, w, effects, f, admitted, 1, "redriven, not completed")
	// The redriving operation commits; the redriven effect is still pending.
	w.restart()
	sp246Pending(t, w, effects, f, admitted, 1, "redriven, after reopen")

	f.fail = ""
	require.ErrorIs(t, sp246Complete(t, w, effects, host, i, f.canonical, sp279Old.Completion-1), ErrCarrierUnderfunded)
	sp246Pending(t, w, effects, f, admitted, 1, "underfunded completion")
	w.restart()

	// Restoration: exactly one application.
	before := host.applies
	require.NoError(t, sp246Complete(t, w, effects, host, i, f.canonical, sp279Old.Completion))
	require.Equal(t, before+1, host.applies)
	w.restart()
	sp246Terminal(t, w, effects, f, 1)
	terminal := w.root()

	for range 2 {
		require.NoError(t, sp246Complete(t, w, effects, host, i, f.canonical, sp279Old.Completion))
		require.Equal(t, before+1, host.applies, "restoration is not applied twice")
		require.Equal(t, terminal, w.root())
		journal := w.store.JournalLen()
		result, err := w.funding.Outcome(route, i.effect, 0, sp279Old.Completion)
		require.NoError(t, err)
		require.False(t, result.Applied, "the redriven delivery has no second outcome")
		require.True(t, result.Terminal)
		require.Equal(t, journal, w.store.JournalLen())
		require.Equal(t, terminal, w.root())
		w.unchanged("redrive after restoration", ErrCarrierFunding, redrive(^uint64(0)))
		w.unchanged("re-admission after restoration", ErrCarrierFunding, func() error {
			_, e := w.funding.Accept(route, i.effect, 1, ^uint64(0))
			return e
		})
		w.block.epoch += 1000
		w.restart()
		require.Equal(t, terminal, w.root())
		sp246Terminal(t, w, effects, f, 1)
	}
	require.True(t, bytes.Equal(f.canonical, []byte("settled")))
}

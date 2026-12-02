package drwa

import (
	"bytes"
	"errors"
	"sync"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"
)

// This fixture exercises the borrowed native journal and retained records.
// It is deliberately not a native carrier, finality verifier or token credit.
type valueCompletionFixture struct {
	store          *qualNativeStore
	identity       valueEffectIdentity
	canonical      []byte
	fail           string
	enter, release chan struct{}
}

var fixtureFailure = errors.New("fixture prerequisite unavailable")
var fixtureOpenKey = []byte(core.ProtectedKeyPrefix + "DRWA@test@value-open")
var fixtureResultKey = []byte(core.ProtectedKeyPrefix + "DRWA@test@value-result")

func (f *valueCompletionFixture) IsInterfaceNil() bool { return f == nil }
func (f *valueCompletionFixture) Verify(i valueEffectIdentity, evidence []byte) error {
	if f.fail == "verify" || i.class != f.identity.class || !bytes.Equal(i.token, f.identity.token) ||
		!bytes.Equal(i.effect, f.identity.effect) || !bytes.Equal(i.commitment, f.identity.commitment) ||
		!bytes.Equal(evidence, f.canonical) {
		return fixtureFailure
	}
	return nil
}
func (f *valueCompletionFixture) read(key []byte) ([]byte, error) {
	a, err := f.store.GetExistingAccount(core.SystemAccountAddress)
	if err != nil {
		return nil, err
	}
	v, _, err := a.(state.UserAccountHandler).RetrieveValue(key)
	return v, err
}
func (f *valueCompletionFixture) Open(i valueEffectIdentity) (bool, error) {
	if f.fail == "read" {
		return false, fixtureFailure
	}
	if f.fail == "read-after" {
		result, err := f.read(fixtureResultKey)
		if err != nil || len(result) != 0 {
			return false, fixtureFailure
		}
	}
	raw, err := f.read(fixtureOpenKey)
	if err != nil {
		return false, err
	}
	if len(raw) != 0 && !bytes.Equal(raw, i.commitment) {
		return false, fixtureFailure
	}
	return len(raw) != 0, nil
}
func (f *valueCompletionFixture) Apply(i valueEffectIdentity, evidence []byte, gas uint64) (*vmcommon.VMOutput, error) {
	if f.enter != nil {
		close(f.enter)
		<-f.release
	}
	if f.fail == "before" {
		return nil, fixtureFailure
	}
	a, err := f.store.GetExistingAccount(core.SystemAccountAddress)
	if err != nil {
		return nil, err
	}
	u := a.(state.UserAccountHandler)
	// A sentinel records one completed application, not transferred value.
	raw, _, err := u.RetrieveValue(fixtureResultKey)
	if err != nil {
		return nil, err
	}
	if len(raw) != 0 || gas != sp279Old.Completion {
		return nil, fixtureFailure
	}
	if err = u.SaveKeyValue(fixtureResultKey, evidence); err != nil {
		return nil, err
	}
	if f.fail != "still-open" {
		if err = u.SaveKeyValue(fixtureOpenKey, nil); err != nil {
			return nil, err
		}
	}
	if err = f.store.SaveAccount(u); err != nil {
		return nil, err
	}
	switch f.fail {
	case "after":
		return nil, fixtureFailure
	case "non-ok":
		return &vmcommon.VMOutput{ReturnCode: vmcommon.UserError}, nil
	case "nil":
		return nil, nil
	}
	return &vmcommon.VMOutput{ReturnCode: vmcommon.Ok}, nil
}

func valueCompletionWorld(t *testing.T, class, outcome string) (*sp279World, *OpenEffects, *valueCompletionFixture) {
	t.Helper()
	w := sp279World_(t, sp223Ample(), map[string]CarrierPrice{class: sp279Old})
	effects, err := NewOpenEffects(ArgsOpenEffects{Accounts: w.store, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: w.hasher, RecordBytes: 4096})
	require.NoError(t, err)
	i := valueEffectIdentity{class, []byte("TOKEN-123456"), w.hasher.Compute("effect"), w.hasher.Compute("context")}
	f := &valueCompletionFixture{store: w.store, identity: i, canonical: []byte(outcome)}
	require.NoError(t, effects.Initialize(i.token))
	_, err = w.funding.Accept(class, i.effect, 1, sp279Total(sp279Old, 1))
	require.NoError(t, err)
	require.NoError(t, effects.Add(i.token, i.effect, i.commitment))
	qualRecordPut(t, w.store, fixtureOpenKey, i.commitment)
	w.restart()
	return w, effects, f
}

func runValueCompletion(t *testing.T, w *sp279World, effects *OpenEffects, f *valueCompletionFixture,
	i valueEffectIdentity, evidence []byte, provided uint64) error {
	t.Helper()
	b, err := NewRollbackContainment(w.store)
	require.NoError(t, err)
	v, err := newValueEffectCompletion(b, w.funding, effects, f)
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

func TestValueEffectCompletionFailureRestoration(t *testing.T) {
	// Route labels are fixture prices, not a selection of actual wire forms.
	for _, route := range []string{"ESDTTransfer", "ESDTNFTTransfer", "MultiESDTNFTTransfer", "DRWAAuthorizedTransfer", "DRWAAdministrativeTransfer"} {
		for _, outcome := range []string{"settled", "refunded"} {
			t.Run(route+"/"+outcome, func(t *testing.T) {
				w, effects, f := valueCompletionWorld(t, route, outcome)
				root := w.root()
				for _, fail := range []string{"verify", "read", "before", "after", "non-ok", "nil", "still-open", "read-after"} {
					f.fail = fail
					require.Error(t, runValueCompletion(t, w, effects, f, f.identity, f.canonical, sp279Old.Completion))
					require.Equal(t, root, w.root())
					require.Zero(t, w.store.JournalLen())
					retained, err := w.funding.Read(route, f.identity.effect)
					require.NoError(t, err)
					require.Equal(t, CarrierOpen, retained.Phase)
					count, _, err := effects.Read(f.identity.token)
					require.NoError(t, err)
					require.EqualValues(t, 1, count)
				}
				f.fail = ""
				require.ErrorIs(t, runValueCompletion(t, w, effects, f, f.identity, f.canonical, sp279Old.Completion-1), ErrCarrierUnderfunded)
				require.Equal(t, root, w.root())
				w.notifier.change(sp279Schedule(map[string]CarrierPrice{route: sp279New}))
				w.restart()
				require.NoError(t, runValueCompletion(t, w, effects, f, f.identity, f.canonical, sp279Old.Completion))
				w.restart()
				retained, err := w.funding.Read(route, f.identity.effect)
				require.NoError(t, err)
				require.Equal(t, CarrierTerminal, retained.Phase)
				require.Equal(t, sp279Old, retained.Price)
				count, _, err := effects.Read(f.identity.token)
				require.NoError(t, err)
				require.Zero(t, count)
				result, err := f.read(fixtureResultKey)
				require.NoError(t, err)
				require.Equal(t, f.canonical, result)
				terminal := w.root()
				require.NoError(t, runValueCompletion(t, w, effects, f, f.identity, f.canonical, 0))
				require.Error(t, runValueCompletion(t, w, effects, f, f.identity, []byte("other result"), 0))
				require.Equal(t, terminal, w.root())
			})
		}
	}
}

func TestValueEffectCompletionDenialsAndRace(t *testing.T) {
	w, effects, f := valueCompletionWorld(t, "value-fixture", "refund")
	b, err := NewRollbackContainment(w.store)
	require.NoError(t, err)
	_, err = newValueEffectCompletion(nil, w.funding, effects, f)
	require.Error(t, err)
	other, err := NewRollbackContainment(qualRegistrationStore(t, 0))
	require.NoError(t, err)
	_, err = newValueEffectCompletion(other, w.funding, effects, f)
	require.Error(t, err)
	v, err := newValueEffectCompletion(b, w.funding, effects, f)
	require.NoError(t, err)
	root := w.root()
	for _, i := range []valueEffectIdentity{{}, {AdminEffectCarrierClass, f.identity.token, f.identity.effect, f.identity.commitment},
		{f.identity.class, []byte("bad"), f.identity.effect, f.identity.commitment}} {
		require.Error(t, b.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
			_, e := v.complete(op, i, f.canonical, sp279Old.Completion)
			return nil, e
		}))
		require.Equal(t, root, w.root())
	}
	f.enter, f.release = make(chan struct{}), make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	first := make(chan error, 1)
	go func() {
		defer wg.Done()
		first <- b.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
			out, e := v.complete(op, f.identity, f.canonical, sp279Old.Completion)
			return []*vmcommon.VMOutput{out}, e
		})
	}()
	<-f.enter
	err = b.executeOwned(func(op *rollbackOperation) ([]*vmcommon.VMOutput, error) {
		_, e := v.complete(op, f.identity, f.canonical, sp279Old.Completion)
		return nil, e
	})
	require.ErrorIs(t, err, ErrExecutionBusy)
	close(f.release)
	wg.Wait()
	require.NoError(t, <-first)
	_, outputs, err := b.Commit()
	require.NoError(t, err)
	require.Len(t, outputs, 1)
}

func TestValueDestinationGas(t *testing.T) {
	price := sp279Old
	leg := sp279Leg(price)
	remaining, err := valueDestinationGas(price, leg, price.Destination)
	require.NoError(t, err)
	require.Equal(t, price.Refund+price.Completion, remaining)
	_, err = valueDestinationGas(price, leg-1, 0)
	require.ErrorIs(t, err, ErrCarrierUnderfunded)
	_, err = valueDestinationGas(price, leg, price.Destination+1)
	require.Error(t, err)
	_, err = valueDestinationGas(CarrierPrice{Destination: ^uint64(0), Completion: 1}, ^uint64(0), 0)
	require.Error(t, err)
}

// Three independent native account journals: a blocked source cannot consume
// either neighbouring source's funding or pending work. This is a component
// isolation test, not native cross-shard transport qualification.
func TestValueEffectCompletionThreeStores(t *testing.T) {
	const n = 3
	var worlds [n]*sp279World
	var effects [n]*OpenEffects
	var hosts [n]*valueCompletionFixture
	var roots [n][]byte
	for i := 0; i < n; i++ {
		worlds[i], effects[i], hosts[i] = valueCompletionWorld(t, "value-fixture", "settled")
		roots[i] = worlds[i].root()
	}
	hosts[1].fail = "before"
	for i := 0; i < n; i++ {
		w, f := worlds[i], hosts[i]
		err := runValueCompletion(t, w, effects[i], f, f.identity, f.canonical, sp279Old.Completion)
		if i == 1 {
			require.Error(t, err)
			require.Equal(t, roots[i], w.root())
		} else {
			require.NoError(t, err)
		}
	}
	hosts[1].fail = ""
	require.NoError(t, runValueCompletion(t, worlds[1], effects[1], hosts[1], hosts[1].identity, hosts[1].canonical, sp279Old.Completion))
	for i := 0; i < n; i++ {
		retained, err := worlds[i].funding.Read(hosts[i].identity.class, hosts[i].identity.effect)
		require.NoError(t, err)
		require.Equal(t, CarrierTerminal, retained.Phase)
	}
}

func TestValueEffectCompletionPhaseConsistency(t *testing.T) {
	for _, scenario := range []string{"no-funding", "funding-read", "no-member", "no-accumulator", "missing-open", "terminal-open", "save-failure"} {
		t.Run(scenario, func(t *testing.T) {
			w, effects, f := valueCompletionWorld(t, "value-fixture", "settled")
			i := f.identity
			switch scenario {
			case "no-funding", "funding-read":
				_, k, _, _, err := w.funding.load(i.class, i.effect)
				require.NoError(t, err)
				var raw []byte
				if scenario == "funding-read" {
					raw = []byte{0xff}
				}
				qualRecordPut(t, w.store, k, raw)
			case "no-member":
				k, _, err := effects.member(i.token, i.effect, i.commitment)
				require.NoError(t, err)
				qualRecordPut(t, w.store, k, nil)
			case "no-accumulator":
				k, err := effects.key(i.token)
				require.NoError(t, err)
				qualRecordPut(t, w.store, k, nil)
			case "missing-open":
				qualRecordPut(t, w.store, fixtureOpenKey, nil)
			case "terminal-open":
				_, err := w.funding.Outcome(i.class, i.effect, 0, sp279Old.Completion)
				require.NoError(t, err)
			case "save-failure":
				w.store.saveErr = fixtureFailure
			}
			w.restart()
			root := w.root()
			require.Error(t, runValueCompletion(t, w, effects, f, i, f.canonical, sp279Old.Completion))
			require.Equal(t, root, w.root())
			require.Zero(t, w.store.JournalLen())
			result, err := f.read(fixtureResultKey)
			require.NoError(t, err)
			require.Empty(t, result)
		})
	}
}

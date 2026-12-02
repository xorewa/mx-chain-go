package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"
	"github.com/multiversx/mx-chain-go/config"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/holders"
	"github.com/multiversx/mx-chain-go/state"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/pelletier/go-toml"
	"github.com/stretchr/testify/require"
)

func qualF3MetaLinkEntries(t *testing.T) uint64 {
	t.Helper()
	profile, err := toml.LoadFile("../../docs/drwa/SYNTHETIC_PROFILE_PROPOSAL.toml")
	require.NoError(t, err)
	require.Equal(t, true, profile.Get("DRWASyntheticLifecycle.ClassifiedSyntheticQualification"))
	validity := profile.Get("DRWASyntheticLifecycle.MaxCertificateValidityMilliseconds").(int64)
	native, err := common.LoadMainConfig("../../cmd/node/config/config.toml")
	require.NoError(t, err)
	entries, err := MetaLinkWindowEntries(uint64(validity), native.GeneralSettings.ChainParametersByEpoch)
	require.NoError(t, err)
	return entries
}

func TestQualF3MetaLinkWindow(t *testing.T) {
	entries := qualF3MetaLinkEntries(t)
	f, protected := qualProtectedFixture(t, false)
	w := &metaLinkWindow{state: protected, entries: entries, hashBytes: f.args.Hasher.Size()}
	old := f.args.Hasher.Compute("rooted predecessor")
	next := f.args.Hasher.Compute("replacement predecessor")
	first := &block.MetaBlockV3{Nonce: 1, PrevHash: old}
	require.EqualValues(t, core.MetachainShardId, first.GetShardID())
	require.NoError(t, w.recordPredecessor(first))
	present, err := w.contains(1, 0, old)
	require.NoError(t, err)
	require.True(t, present)
	present, err = w.contains(1, 0, next)
	require.NoError(t, err)
	require.False(t, present)
	present, err = w.contains(2, 1, next)
	require.NoError(t, err)
	require.False(t, present)

	root, err := f.adb.Commit()
	require.NoError(t, err)
	before := f.adb.JournalLen()
	require.ErrorIs(t, w.recordPredecessor(first), errMetaLinkWindow)
	require.Equal(t, before, f.adb.JournalLen(), "preflight refusal is read-only")

	replacement := &block.MetaBlockV3{Nonce: entries + 1, PrevHash: next}
	require.NoError(t, w.recordPredecessor(replacement))
	present, err = w.contains(entries+1, 0, old)
	require.NoError(t, err)
	require.False(t, present)
	present, err = w.contains(entries+1, entries, next)
	require.NoError(t, err)
	require.True(t, present)

	// Replacement must roll back with the containing block.
	require.NoError(t, f.adb.RevertToSnapshot(before))
	present, err = w.contains(1, 0, old)
	require.NoError(t, err)
	require.True(t, present)
	require.NoError(t, f.adb.RecreateTrie(holders.NewDefaultRootHashesHolder(root)))
	restarted := &metaLinkWindow{state: protected, entries: entries, hashBytes: f.args.Hasher.Size()}
	present, err = restarted.contains(1, 0, old)
	require.NoError(t, err)
	require.True(t, present)

	account, err := protected.systemAccount()
	require.NoError(t, err)
	value, err := w.load(account, 0)
	require.NoError(t, err)
	require.True(t, bytes.Equal(old, value[8:]))
	t.Logf("profile-derived slots=%d key_bytes=%d value_bytes=%d", entries, len(w.slot(0)), len(value))
}

func TestQualF3MetaLinkWindowCapacity(t *testing.T) {
	entries := qualF3MetaLinkEntries(t)
	f, protected := qualProtectedFixture(t, false)
	w := &metaLinkWindow{state: protected, entries: entries, hashBytes: f.args.Hasher.Size()}
	for nonce := uint64(0); nonce <= entries; nonce++ {
		digest := f.args.Hasher.Compute(string(binary.BigEndian.AppendUint64(nil, nonce)))
		require.NoError(t, w.recordPredecessor(&block.MetaBlockV3{Nonce: nonce + 1, PrevHash: digest}))
	}
	bNonce := entries + 1
	var count uint64
	for nonce := uint64(0); nonce <= entries; nonce++ {
		digest := f.args.Hasher.Compute(string(binary.BigEndian.AppendUint64(nil, nonce)))
		got, err := w.contains(bNonce, nonce, digest)
		require.NoError(t, err)
		if got {
			count++
		}
		require.Equal(t, nonce != 0, got)
	}
	require.Equal(t, entries, count)
	t.Logf("capacity fixture observed %d retained nonce/hash records", count)
}

type qualF3LinkWork struct {
	state.AccountsAdapter
	reads, inserts, deletes, saves        uint64
	lookupErr, readErr, writeErr, saveErr error
}
type qualF3LinkAccount struct {
	state.UserAccountHandler
	work *qualF3LinkWork
}

func (w *qualF3LinkWork) GetExistingAccount(address []byte) (vmcommon.AccountHandler, error) {
	if w.lookupErr != nil {
		return nil, w.lookupErr
	}
	a, err := w.AccountsAdapter.GetExistingAccount(address)
	if err != nil {
		return nil, err
	}
	return &qualF3LinkAccount{UserAccountHandler: a.(state.UserAccountHandler), work: w}, nil
}
func (w *qualF3LinkWork) SaveAccount(a vmcommon.AccountHandler) error {
	w.saves++
	if w.saveErr != nil {
		return w.saveErr
	}
	return w.AccountsAdapter.SaveAccount(a.(*qualF3LinkAccount).UserAccountHandler)
}
func (a *qualF3LinkAccount) RetrieveValue(key []byte) ([]byte, uint32, error) {
	a.work.reads++
	if a.work.readErr != nil {
		return nil, 0, a.work.readErr
	}
	return a.UserAccountHandler.RetrieveValue(key)
}
func (a *qualF3LinkAccount) SaveKeyValue(key, value []byte) error {
	if len(value) == 0 {
		a.work.deletes++
	} else {
		a.work.inserts++
	}
	if a.work.writeErr != nil {
		return a.work.writeErr
	}
	return a.UserAccountHandler.SaveKeyValue(key, value)
}
func TestQualF3MetaLinkMeasuredWork(t *testing.T) {
	entries := qualF3MetaLinkEntries(t)
	f, protected := qualProtectedFixture(t, false)
	counted := &qualF3LinkWork{AccountsAdapter: protected.accounts}
	w := &metaLinkWindow{state: &protectedState{accounts: counted}, entries: entries, hashBytes: f.args.Hasher.Size()}
	digest := f.args.Hasher.Compute("fixture predecessor")
	require.NoError(t, w.recordPredecessor(&block.MetaBlockV3{Nonce: 1, PrevHash: digest}))
	require.EqualValues(t, 1, counted.reads)
	require.EqualValues(t, 1, counted.inserts)
	require.Zero(t, counted.deletes)
	require.EqualValues(t, 1, counted.saves)
	t.Logf("first insertion: reads=%d inserts=%d deletes=%d account_saves=%d", counted.reads, counted.inserts, counted.deletes, counted.saves)
	counted.reads, counted.inserts, counted.deletes, counted.saves = 0, 0, 0, 0
	require.NoError(t, w.recordPredecessor(&block.MetaBlockV3{Nonce: entries + 1, PrevHash: digest}))
	require.EqualValues(t, 1, counted.reads)
	require.EqualValues(t, 1, counted.inserts)
	require.EqualValues(t, 1, counted.deletes)
	require.EqualValues(t, 1, counted.saves)
	t.Logf("expired-slot replacement: reads=%d inserts=%d deletes=%d account_saves=%d", counted.reads, counted.inserts, counted.deletes, counted.saves)
}

func TestQualF3MetaLinkWindowFaults(t *testing.T) {
	entries := qualF3MetaLinkEntries(t)
	f, protected := qualProtectedFixture(t, false)
	counted := &qualF3LinkWork{AccountsAdapter: protected.accounts}
	w := &metaLinkWindow{state: &protectedState{accounts: counted}, entries: entries, hashBytes: f.args.Hasher.Size()}
	digest := f.args.Hasher.Compute("valid predecessor")
	b := &block.MetaBlockV3{Nonce: 1, PrevHash: digest}
	require.ErrorIs(t, w.recordPredecessor(&block.MetaBlockV3{}), errMetaLinkWindow)
	require.ErrorIs(t, w.recordPredecessor(&block.HeaderV3{Nonce: 1, PrevHash: digest}), errMetaLinkWindow)
	require.ErrorIs(t, w.recordPredecessor(&block.MetaBlockV3{Nonce: 1}), errMetaLinkWindow)
	present, err := w.contains(1, 0, nil)
	require.NoError(t, err)
	require.False(t, present)
	for _, field := range []*error{&counted.lookupErr, &counted.readErr} {
		*field = errors.New("controlled storage failure")
		require.ErrorIs(t, w.recordPredecessor(b), *field)
		present, err = w.contains(1, 0, digest)
		require.ErrorIs(t, err, *field)
		require.False(t, present)
		*field = nil
	}
	counted.writeErr = errors.New("controlled insert failure")
	require.ErrorIs(t, w.recordPredecessor(b), counted.writeErr)
	counted.writeErr = nil
	counted.saveErr = errors.New("controlled account-save failure")
	require.ErrorIs(t, w.recordPredecessor(b), counted.saveErr)
	counted.saveErr = nil
	require.NoError(t, f.adb.RevertToSnapshot(0))
	require.NoError(t, w.recordPredecessor(b))
	counted.writeErr = errors.New("controlled expiry failure")
	require.ErrorIs(t, w.recordPredecessor(&block.MetaBlockV3{Nonce: entries + 1, PrevHash: digest}), counted.writeErr)
	counted.writeErr = nil
	a, err := protected.systemAccount()
	require.NoError(t, err)
	require.NoError(t, a.SaveKeyValue(w.slot(0), []byte{1}))
	require.NoError(t, protected.accounts.SaveAccount(a))
	require.ErrorIs(t, w.recordPredecessor(b), errMetaLinkWindow)
	present, err = w.contains(1, 0, digest)
	require.ErrorIs(t, err, errMetaLinkWindow)
	require.False(t, present)
}

func TestQualF3WindowDerivationInputs(t *testing.T) {
	profile, err := toml.LoadFile("../../docs/drwa/SYNTHETIC_PROFILE_PROPOSAL.toml")
	require.NoError(t, err)
	validity := uint64(profile.Get("DRWASyntheticLifecycle.MaxCertificateValidityMilliseconds").(int64))
	params := []config.ChainParametersByEpochConfig{{RoundDuration: validity}}
	entries, err := MetaLinkWindowEntries(validity, params)
	require.NoError(t, err)
	require.EqualValues(t, 1, entries)
	_, err = MetaLinkWindowEntries(0, params)
	require.ErrorIs(t, err, errMetaLinkWindow)
	_, err = MetaLinkWindowEntries(validity, nil)
	require.ErrorIs(t, err, errMetaLinkWindow)
	_, err = MetaLinkWindowEntries(validity, []config.ChainParametersByEpochConfig{{}})
	require.ErrorIs(t, err, errMetaLinkWindow)
}

func TestQualF3MetaLinkEmptyNativeTrie(t *testing.T) {
	store := qualContainmentStore(t)
	a, err := store.LoadAccount(core.SystemAccountAddress)
	require.NoError(t, err)
	require.NoError(t, store.SaveAccount(a))
	_, err = store.Commit()
	require.NoError(t, err)
	f, _ := qualProtectedFixture(t, false)
	w := &metaLinkWindow{state: &protectedState{accounts: store}, entries: qualF3MetaLinkEntries(t), hashBytes: f.args.Hasher.Size()}
	ok, err := w.contains(1, 0, f.args.Hasher.Compute("unit predecessor"))
	require.NoError(t, err)
	require.False(t, ok)
}

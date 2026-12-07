package drwa

import (
	"bytes"
	"encoding/binary"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/core/check"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/state"
)

const metaLinkPrefix = core.ProtectedKeyPrefix + "DRWA@metaLinkR1@"

var errMetaLinkWindow = errors.New("invalid DRWA metachain link window")

// MetaLinkWindowEntries derives the maximum retained nonce distance from the
// explicitly classified certificate validity duration and the minimum configured
// native round duration. Ceil division covers a partial round without adding an
// independent capacity input. Time validity remains a separate admission check.
func MetaLinkWindowEntries(validityMillis uint64, native []config.ChainParametersByEpochConfig) (uint64, error) {
	if validityMillis == 0 || len(native) == 0 {
		return 0, errMetaLinkWindow
	}
	minimum := native[0].RoundDuration
	for _, p := range native {
		if p.RoundDuration == 0 {
			return 0, errMetaLinkWindow
		}
		minimum = min(minimum, p.RoundDuration)
	}
	entries := validityMillis / minimum
	if validityMillis%minimum != 0 {
		entries++
	}
	return entries, nil
}

// metaLinkWindow owns fixed nonce/hash records in the existing protected
// system-account trie. Slot keys are bounded by entries, and the stored nonce
// prevents a replaced record from authenticating another nonce. No business
// record budget, in-memory tip or independent commit is used.
type metaLinkWindow struct {
	state     *protectedState
	entries   uint64
	hashBytes int
}

func (w *metaLinkWindow) slot(nonce uint64) []byte {
	return binary.BigEndian.AppendUint64([]byte(metaLinkPrefix), nonce%w.entries)
}

// load checks the physical record before any writer may mutate the slot.
func (w *metaLinkWindow) load(a state.UserAccountHandler, nonce uint64) ([]byte, error) {
	raw, _, err := a.RetrieveValue(w.slot(nonce))
	if errors.Is(err, state.ErrNilTrie) && len(a.GetRootHash()) == 0 {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if len(raw) != 0 && (len(raw) != 8+w.hashBytes || binary.BigEndian.Uint64(raw)%w.entries != nonce%w.entries) {
		return nil, errMetaLinkWindow
	}
	return raw, nil
}

// recordPredecessor is called only after the account stores are positioned at
// B's executed predecessor root. The preflight is read-only: the only possible
// occupied slot must be an expired record. Save and deletion share B's journal.
func (w *metaLinkWindow) recordPredecessor(b data.HeaderHandler) error {
	if b.GetShardID() != core.MetachainShardId || b.GetNonce() == 0 || len(b.GetPrevHash()) != w.hashBytes {
		return errMetaLinkWindow
	}
	nonce := b.GetNonce() - 1
	a, err := w.state.systemAccount()
	if err != nil {
		return err
	}
	old, err := w.load(a, nonce)
	if err != nil {
		return err
	}
	if len(old) != 0 {
		if nonce < w.entries || binary.BigEndian.Uint64(old) > nonce-w.entries {
			return errMetaLinkWindow
		}
		// Remove the expired record before installing its successor.
		if err = a.SaveKeyValue(w.slot(nonce), nil); err != nil {
			return err
		}
	}
	raw := append(binary.BigEndian.AppendUint64(nil, nonce), b.GetPrevHash()...)
	if err = a.SaveKeyValue(w.slot(nonce), raw); err != nil {
		return err
	}
	return w.state.accounts.SaveAccount(a)
}

// contains checks only the rooted R1 store. A false result is not a proof or
// an admission, and can never select a node-local header fallback.
func (w *metaLinkWindow) contains(bNonce, nonce uint64, hash []byte) (bool, error) {
	if nonce >= bNonce || bNonce-nonce > w.entries || len(hash) != w.hashBytes {
		return false, nil
	}
	a, err := w.state.systemAccount()
	if err != nil {
		return false, err
	}
	return w.containsAccount(a, bNonce, nonce, hash)
}

func (w *metaLinkWindow) capacity() uint64     { return w.entries }
func (w *metaLinkWindow) IsInterfaceNil() bool { return w == nil }

// containsAccount is shared by the executing owner and a pinned read-only
// final native account observation. It never falls back to another store.
func (w *metaLinkWindow) containsAccount(a state.UserAccountHandler, bNonce, nonce uint64, hash []byte) (bool, error) {
	if nonce >= bNonce || bNonce-nonce > w.entries || len(hash) != w.hashBytes {
		return false, nil
	}
	raw, err := w.load(a, nonce)
	if err != nil {
		return false, err
	}
	return len(raw) != 0 && binary.BigEndian.Uint64(raw) == nonce && bytes.Equal(raw[8:], hash), nil
}

// committedMetaLinkWindow contains only an AccountRepository-selected final
// root; it cannot invoke the executing account owner or mutate a slot.
type committedMetaLinkWindow struct {
	window  *metaLinkWindow
	account state.UserAccountHandler
}

func (w *committedMetaLinkWindow) capacity() uint64 { return w.window.capacity() }
func (w *committedMetaLinkWindow) IsInterfaceNil() bool {
	return w == nil || w.window == nil || check.IfNil(w.account)
}
func (w *committedMetaLinkWindow) contains(bNonce, nonce uint64, hash []byte) (bool, error) {
	return w.window.containsAccount(w.account, bNonce, nonce, hash)
}

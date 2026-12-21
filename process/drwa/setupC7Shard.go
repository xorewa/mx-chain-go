package drwa

import (
	"bytes"
	"errors"

	"github.com/multiversx/mx-chain-core-go/core/check"

	"github.com/multiversx/mx-chain-go/state"
)

// ErrNativeC7Binding indicates that the selected F09-18 operation lacks a
// verified owner, its linked native state or an applicable source.
var ErrNativeC7Binding = errors.New("missing or invalid F09-18 native C7 binding")

// BindC7RootEffectivity installs the selected execution shard's local
// effectivity owner before its readiness consumer can be registered.
func (s *SetupShard) BindC7RootEffectivity(roots RootEffectivityReader) error {
	if s == nil || s.c7RootCheck != nil || check.IfNil(roots) {
		return ErrNativeC7Binding
	}
	s.c7RootCheck = &RootOpenFenceCheck{reader: roots}
	return nil
}

func (s *SetupShard) verifyC7LocalInception(token []byte, epoch uint64, hash []byte) error {
	if s.c7RootCheck == nil || epoch != registrationGenesisEpoch {
		return nil
	}
	current := s.args.Dependencies.current
	return verifyReadOnlyNativeState([]state.AccountsAdapter{s.args.Accounts}, func() error {
		prepared, _, err := readRequalificationHead(s.codec, current, token)
		if err != nil || prepared.phase != "IDLE" {
			return keepNodeLocalFault(err, ErrNativeC7Binding)
		}
		gotEpoch, gotHash := prepared.current()
		if gotEpoch != epoch || !bytes.Equal(gotHash, hash) {
			return ErrNativeC7Binding
		}
		recovery, _, err := readRecoveryHead(s.codec, current, token)
		if err != nil || recovery.phase != "IDLE" || recovery.sourceEpoch != epoch || !bytes.Equal(recovery.sourceHash, hash) {
			return keepNodeLocalFault(err, ErrNativeC7Binding)
		}
		return s.c7RootCheck.VerifyNoBlockingRootFence(token, epoch, hash)
	}, ErrNativeC7Binding)
}

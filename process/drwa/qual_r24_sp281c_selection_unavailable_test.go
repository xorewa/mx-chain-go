package drwa

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

// An importer without the local retained-application owner supplies no
// target. Nothing here installs an ACK authority or manufactures a receipt.
func TestQualR24SP281CSelectionWithoutRetention(t *testing.T) {
	s := &RegistrationAckShardSelection{owner: &FinalityImport{}}
	target, err := s.SelectRetained(context.Background(), []byte("ordinary token label"), nil)
	require.ErrorIs(t, err, ErrRegistrationAckUnavailable)
	require.Equal(t, RegistrationAckShardTarget{}, target)
}

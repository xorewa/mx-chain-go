package drwa

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"
)

// NewPhaseAcknowledgements refuses, with ErrPhaseAcknowledgement, a presenter
// without a marshaller or without a hasher (its record codec cannot be
// built), and one over a store with uncommitted changes (its rollback
// containment is created only over a committed store: a node creates its
// owners before any block). The control is the same arguments with the
// committed store.
func TestQualSP238PresenterConstructionRefusals(t *testing.T) {
	c := sp238ChainNew(t)
	args := func() ArgsPhaseAcknowledgements {
		return ArgsPhaseAcknowledgements{Accounts: c.meta.store, Marshaller: &marshal.GogoProtoMarshalizer{}, Hasher: c.meta.hasher,
			RecordBytes: 4096, Shards: 3, Host: c.meta.host}
	}
	presenter, err := NewPhaseAcknowledgements(args())
	require.NoError(t, err, "control")
	require.NotNil(t, presenter)

	noMarshaller := args()
	noMarshaller.Marshaller = nil
	noHasher := args()
	noHasher.Hasher = nil
	for label, a := range map[string]ArgsPhaseAcknowledgements{"no marshaller": noMarshaller, "no hasher": noHasher} {
		presenter, err := NewPhaseAcknowledgements(a)
		require.ErrorIs(t, err, ErrPhaseAcknowledgement, label)
		require.Nil(t, presenter, label)
	}

	qualRecordPut(t, c.meta.store, []byte("an uncommitted change"), []byte{1})
	require.NotZero(t, c.meta.store.JournalLen())
	presenter, err = NewPhaseAcknowledgements(args())
	require.ErrorIs(t, err, ErrPhaseAcknowledgement, "a store with uncommitted changes")
	require.ErrorIs(t, err, ErrUncommittedState)
	require.Nil(t, presenter)
}

package drwa

import (
	"errors"
	"fmt"
	"testing"

	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/stretchr/testify/require"
)

// A valid committed class list is the positive control. A malformed inner
// frame reaches registrationRecords.unframe after its outer list was accepted.
func TestY12R59ActionClassInnerDecoderKeepsCause(t *testing.T) {
	codec := sp238CEBCodec(t)
	valid, err := encodeActionClasses(codec, sp238TestClasses())
	require.NoError(t, err)
	_, err = decodeActionClasses(codec, valid)
	require.NoError(t, err)

	malformed := []byte("malformed inner frame")
	outer, err := codec.frame(malformed)
	require.NoError(t, err)
	_, sourceErr := codec.unframe(malformed, 3)
	require.Error(t, sourceErr, "the first source must actually fail")
	beforeRoot, err := codec.state.accounts.RootHash()
	require.NoError(t, err)
	beforeJournal := codec.state.accounts.JournalLen()
	_, err = decodeActionClasses(codec, outer)
	require.ErrorIs(t, err, ErrActionClasses)
	afterRoot, rootErr := codec.state.accounts.RootHash()
	require.NoError(t, rootErr)
	require.Equal(t, beforeRoot, afterRoot)
	require.Equal(t, beforeJournal, codec.state.accounts.JournalLen())
	require.ErrorIs(t, err, sourceErr, "the first consumer must retain the decoder cause")
}

func TestY12R59ActionClassFramingKeepsCause(t *testing.T) {
	classes := []config.DRWAActionClass{{Name: "TOKEN_CLASS", SubjectKind: byte(governedSubjectToken), TokenAffecting: true}}
	for failAt := 1; failAt <= 4; failAt++ {
		t.Run(fmt.Sprintf("frame_%d", failAt), func(t *testing.T) {
			codec := sp238CEBCodec(t)
			_, err := encodeActionClasses(codec, classes)
			require.NoError(t, err, "valid class and native framing are the positive control")
			beforeRoot, err := codec.state.accounts.RootHash()
			require.NoError(t, err)
			beforeJournal := codec.state.accounts.JournalLen()
			real := &marshal.GogoProtoMarshalizer{}
			sourceErr := errors.New("selected native frame failure")
			calls := 0
			codec.marshaller = &mock.MarshalizerStub{
				MarshalCalled: func(obj interface{}) ([]byte, error) {
					calls++
					if calls == failAt {
						return nil, sourceErr
					}
					return real.Marshal(obj)
				},
				UnmarshalCalled: real.Unmarshal,
			}
			_, err = encodeActionClasses(codec, classes)
			require.Equal(t, failAt, calls, "the selected frame call must be reached")
			require.ErrorIs(t, err, ErrActionClasses)
			afterRoot, rootErr := codec.state.accounts.RootHash()
			require.NoError(t, rootErr)
			require.Equal(t, beforeRoot, afterRoot)
			require.Equal(t, beforeJournal, codec.state.accounts.JournalLen())
			require.ErrorIs(t, err, sourceErr, "the selected frame cause must reach the first consumer")
		})
	}
}

func TestY12R59ActionClassOuterDecoderKeepsCause(t *testing.T) {
	codec := sp238CEBCodec(t)
	valid, err := encodeActionClasses(codec, sp238TestClasses())
	require.NoError(t, err)
	_, err = decodeActionClasses(codec, valid)
	require.NoError(t, err)
	malformed := []byte("not a framed class list")
	_, sourceErr := registrationBoundedFields(codec, malformed, 1, codec.maxBytes/2, codec.maxBytes)
	require.Error(t, sourceErr)
	beforeRoot, err := codec.state.accounts.RootHash()
	require.NoError(t, err)
	beforeJournal := codec.state.accounts.JournalLen()
	_, err = decodeActionClasses(codec, malformed)
	require.ErrorIs(t, err, ErrActionClasses)
	afterRoot, rootErr := codec.state.accounts.RootHash()
	require.NoError(t, rootErr)
	require.Equal(t, beforeRoot, afterRoot)
	require.Equal(t, beforeJournal, codec.state.accounts.JournalLen())
	require.ErrorIs(t, err, sourceErr, "the bounded-field decoder cause must reach the first consumer")
}

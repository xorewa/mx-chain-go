package drwa

import (
	"bytes"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/testscommon/integrationtests"
)

// A committed class list with ONE token-subject class whose name is the
// longest the list's admission accepts (encodeActionClasses, record bound
// 4096). RE-AIMED with the correction of DEFECTS item 47: before it, the
// admission accepted a 4074-byte name whose counter key - the frame of
// {network domain, subject, name} - was over the record bound, and this test
// pinned that every activation under that list was refused. The admission
// now refuses that list; under the longest name it accepts, the counter key
// fits and the activation takes place and writes the class's counter.
func TestQualSP238ActivationUnderTheLongestAdmittedClassName(t *testing.T) {
	codec, err := newRegistrationRecords(integrationtests.CreateInMemoryShardAccountsDB(), &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), 4096)
	require.NoError(t, err)
	list := func(n int) []config.DRWAActionClass {
		return []config.DRWAActionClass{{Name: "TEST_TOKEN_" + string(bytes.Repeat([]byte("N"), n)), SubjectKind: 1, TokenAffecting: true}}
	}
	longest := 0
	for n := 1; n < 4096; n++ {
		if _, e := encodeActionClasses(codec, list(n)); e != nil {
			break
		}
		longest = n
	}
	require.NotZero(t, longest)
	encoded, err := encodeActionClasses(codec, list(longest))
	require.NoError(t, err, "the list is admitted")

	_, err = encodeActionClasses(codec, list(4074-len("TEST_TOKEN_")))
	require.ErrorIs(t, err, ErrActionClasses, "the 4074-byte name admitted before the correction is refused at admission")

	e := sp238EntryNew(t, &sp238Entry{seed: func(e *sp238Entry, accounts state.AccountsAdapter) {
		e.put(accounts, []byte(actionClassesKey), encoded)
	}})
	name := []byte(list(longest)[0].Name)
	subject := qualRecordFrame([]byte{1}, e.token)
	key, err := codec.frame(e.r.ctx.network, subject, name)
	require.NoError(t, err, "the counter key of the admitted class fits one record")
	code, err := e.r.run()
	require.NoError(t, err)
	require.Equal(t, vmcommon.Ok, code)
	require.Equal(t, make([]byte, 8), e.value(append([]byte(governedActionPrefix+"nonce@"), key...)), "the class's counter is initialized")
	require.Equal(t, qualRecordFrame(e.token, qualA38U64(1), []byte("SETUP")), e.value(append([]byte(lifecycleRecordPrefix), qualRecordFrame(e.token)...)))
	t.Logf("SP2-38_LONG_CLASS_NAME longest admitted name %d bytes; domain %d bytes; the activation takes place", len(name), len(e.r.ctx.network))
}

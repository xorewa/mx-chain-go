package drwa

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/state"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

type y14R59ResultFaultMarshaller struct {
	marshal.Marshalizer
	at, calls  int
	targetUser bool
	hit        bool
	fault      error
}

func (m *y14R59ResultFaultMarshaller) Unmarshal(target interface{}, raw []byte) error {
	if err := m.Marshalizer.Unmarshal(target, raw); err != nil {
		return err
	}
	if m.targetUser {
		if _, ok := target.(state.UserAccountHandler); ok {
			m.hit = true
			return m.fault
		}
		return nil
	}
	m.calls++
	if m.calls == m.at {
		m.hit = true
		return m.fault
	}
	return nil
}

func TestY14R59ResultAccountReadPreservesNativeDecoderFailure(t *testing.T) {
	fixture := qualNativeReaderFixture(t, false, 1)
	reader, err := NewResultAccountReader(qualReaderArgs(false))
	require.NoError(t, err)
	cause := errors.New("test-only native account decoder unavailable")
	faulting := &y14R59ResultFaultMarshaller{
		Marshalizer: reader.args.Marshaller, targetUser: true,
		fault: vm.DRWALocalRecordFault("test-only native account decoder", cause),
	}
	reader.args.Marshaller = faulting
	_, err = reader.Read(fixture.anchor, 1, fixture.address, fixture.key, fixture.w, fixture.budget)
	require.True(t, faulting.hit, "valid native account bytes reached the faulting decoder")
	require.ErrorIs(t, err, cause)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
}

func TestY14R59ResultAbsencePreservesNativeDecoderFailure(t *testing.T) {
	fixture := qualNativeReaderFixture(t, false, 1)
	reader, err := NewResultAccountReader(qualReaderArgs(false))
	require.NoError(t, err)
	cause := errors.New("test-only absence account decoder unavailable")
	faulting := &y14R59ResultFaultMarshaller{
		Marshalizer: reader.args.Marshaller, targetUser: true,
		fault: vm.DRWALocalRecordFault("test-only absence account decoder", cause),
	}
	reader.args.Marshaller = faulting
	err = reader.readAbsent(fixture.anchor, 1, fixture.address, []byte("test-only absent item"), fixture.w, fixture.budget)
	require.True(t, faulting.hit, "valid native account bytes reached the faulting decoder")
	require.ErrorIs(t, err, cause)
	require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
}

func TestY14R59ResultHeaderDecodePreservesNativeDecoderFailure(t *testing.T) {
	for _, tc := range []struct {
		name  string
		shard uint32
		at    int
	}{
		{name: "meta carrying", shard: core.MetachainShardId, at: 1},
		{name: "meta executed", shard: core.MetachainShardId, at: 2},
		{name: "shard carrying", shard: 1, at: 1},
		{name: "shard executed", shard: 1, at: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := qualReaderArgs(false)
			reader, err := NewResultAccountReader(args)
			require.NoError(t, err)
			var header interface{} = &block.HeaderV3{Nonce: 7, ShardID: tc.shard}
			if tc.shard == core.MetachainShardId {
				header = &block.MetaBlockV3{Nonce: 7}
			}
			encoded, err := args.Marshaller.Marshal(header)
			require.NoError(t, err)
			cause := errors.New("test-only native header decoder unavailable")
			faulting := &y14R59ResultFaultMarshaller{
				Marshalizer: args.Marshaller, at: tc.at,
				fault: vm.DRWALocalRecordFault("test-only native header decoder", cause),
			}
			reader.args.Marshaller = faulting
			_, _, err = reader.decodeExecution(tc.shard, AccountItemWitness{Header: encoded, ExecutedHeader: encoded})
			require.True(t, faulting.hit, "valid encoded header reached the selected decoder")
			require.ErrorIs(t, err, cause)
			require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
		})
	}
}

type y14R59ResultFaultTrie struct {
	common.Trie
	at, calls             int
	verifyAt, verifyCalls int
	fault                 error
}

func (tr *y14R59ResultFaultTrie) VerifyProof(root, key []byte, proof [][]byte) (bool, error) {
	valid, err := tr.Trie.VerifyProof(root, key, proof)
	if err != nil || !valid {
		return valid, err
	}
	tr.verifyCalls++
	if tr.verifyCalls == tr.verifyAt {
		return false, tr.fault
	}
	return true, nil
}

func (tr *y14R59ResultFaultTrie) Recreate(root common.RootHashHolder) (common.Trie, error) {
	child, err := tr.Trie.Recreate(root)
	if err != nil {
		return nil, err
	}
	tr.calls++
	if tr.calls == tr.at {
		return &y14R59ResultFaultChild{Trie: child, fault: tr.fault}, nil
	}
	return child, nil
}

func TestY14R59ResultAccountReadPreservesNativeProofFailure(t *testing.T) {
	for _, tc := range []struct {
		name string
		at   int
	}{
		{name: "account proof", at: 1},
		{name: "item proof", at: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := qualNativeReaderFixture(t, false, 1)
			reader, err := NewResultAccountReader(qualReaderArgs(false))
			require.NoError(t, err)
			cause := errors.New("test-only native proof verifier unavailable")
			fault := vm.DRWALocalRecordFault("test-only native proof", cause)
			reader.proofTrie = &y14R59ResultFaultTrie{Trie: reader.proofTrie, verifyAt: tc.at, fault: fault}
			_, err = reader.Read(fixture.anchor, 1, fixture.address, fixture.key, fixture.w, fixture.budget)
			require.ErrorIs(t, err, cause)
			require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
		})
	}
}

type y14R59ResultFaultChild struct {
	common.Trie
	fault error
}

func (tr *y14R59ResultFaultChild) Get(key []byte) ([]byte, uint32, error) {
	value, depth, err := tr.Trie.Get(key)
	if err != nil {
		return value, depth, err
	}
	return nil, 0, tr.fault
}

func (tr *y14R59ResultFaultChild) GetWithVersion(key []byte) ([]byte, uint32, uint32, error) {
	_, _, _, err := tr.Trie.GetWithVersion(key)
	if err != nil {
		return nil, 0, 0, err
	}
	return nil, 0, 0, tr.fault
}

func TestY14R59ResultAccountReadPreservesNativeTrieFailure(t *testing.T) {
	for _, tc := range []struct {
		name string
		at   int
	}{
		{name: "main account trie", at: 1},
		{name: "account data trie", at: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := qualNativeReaderFixture(t, false, 1)
			reader, err := NewResultAccountReader(qualReaderArgs(false))
			require.NoError(t, err)
			cause := errors.New("test-only authenticated item trie unavailable")
			fault := vm.DRWALocalRecordFault("test-only result item trie", cause)
			reader.proofTrie = &y14R59ResultFaultTrie{Trie: reader.proofTrie, at: tc.at, fault: fault}
			_, err = reader.Read(fixture.anchor, 1, fixture.address, fixture.key, fixture.w, fixture.budget)
			require.ErrorIs(t, err, cause)
			require.Equal(t, vm.DRWANodeLocal, vm.ClassOfDRWAError(err))
		})
	}
}

package block

import (
	"errors"
	"testing"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/stretchr/testify/require"
)

// Lane J2: every executed block extends this node's INITIAL checkpoints after
// the import phase opened it; the extension's result never reaches the block.

type j2ExtendingImport struct {
	beginErr, extendErr error
	calls               []string
}

func (s *j2ExtendingImport) BeginBlock(data.HeaderHandler, []byte) error {
	s.calls = append(s.calls, "begin")
	return s.beginErr
}
func (s *j2ExtendingImport) EndBlock(bool) { s.calls = append(s.calls, "end") }
func (s *j2ExtendingImport) ExtendNativeInitialCheckpoints(data.HeaderHandler) error {
	s.calls = append(s.calls, "extend")
	return s.extendErr
}
func (s *j2ExtendingImport) IsInterfaceNil() bool { return s == nil }

func TestQualClaudeJ2BeginBlockExtendsInitialCheckpoints(t *testing.T) {
	header := &block.HeaderV3{Nonce: 7}
	ok := &j2ExtendingImport{}
	bp := &baseProcessor{drwaFinalityImport: ok}
	require.NoError(t, bp.beginDRWAFinalityImport(header, []byte("hash")))
	require.Equal(t, []string{"begin", "extend"}, ok.calls, "once per block, after the import phase")

	failing := &j2ExtendingImport{extendErr: errors.New("pending or degraded: node-local bookkeeping")}
	bp = &baseProcessor{drwaFinalityImport: failing}
	require.NoError(t, bp.beginDRWAFinalityImport(header, []byte("hash")), "the extension never fails the block")

	refused := &j2ExtendingImport{beginErr: errors.New("import refused")}
	bp = &baseProcessor{drwaFinalityImport: refused}
	require.Error(t, bp.beginDRWAFinalityImport(header, []byte("hash")))
	require.Equal(t, []string{"begin"}, refused.calls, "no extension for a block that did not begin")

	require.NoError(t, (&baseProcessor{}).beginDRWAFinalityImport(header, []byte("hash")), "ordinary nodes: no owner")
}

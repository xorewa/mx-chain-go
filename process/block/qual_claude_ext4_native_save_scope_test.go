package block

import (
	"errors"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/vm"
	"github.com/stretchr/testify/require"
)

var errClaudeExt4Closing = errors.New("claude ext4: owner closing")

// claudeExt4GateOwner is a window owner with the optional shutdown gate.
type claudeExt4GateOwner struct {
	r17WindowOwner
	closing  bool
	entered  int
	released int
}

func (o *claudeExt4GateOwner) EnterNativeSave() (func(), error) {
	if o.closing {
		return nil, errClaudeExt4Closing
	}
	o.entered++
	return func() { o.released++ }, nil
}

type claudeExt4GateImport struct {
	owner process.DRWANativeWindowRetention
}

func (i *claudeExt4GateImport) BeginBlock(data.HeaderHandler, []byte) error { return nil }
func (i *claudeExt4GateImport) EndBlock(bool)                               {}
func (i *claudeExt4GateImport) IsInterfaceNil() bool                        { return i == nil }
func (i *claudeExt4GateImport) NativeWindowRetention() process.DRWANativeWindowRetention {
	return i.owner
}

// EXT-4 shutdown race: a closing DRWA owner refuses new block work at every
// entry before any processing or native save, so the refused block is neither
// executed nor committed on this node.
func TestClaudeExt4ClosingOwnerRefusesBlockWorkAtEveryEntry(t *testing.T) {
	owner := &claudeExt4GateOwner{closing: true}
	base := &baseProcessor{drwaFinalityImport: &claudeExt4GateImport{owner}}
	sp := &shardProcessor{baseProcessor: base}
	mp := &metaProcessor{baseProcessor: base}
	haveTime := func() time.Duration { return time.Second }

	require.ErrorIs(t, sp.ProcessBlock(&block.HeaderV3{}, &block.Body{}, haveTime), errClaudeExt4Closing)
	require.ErrorIs(t, sp.CommitBlock(&block.HeaderV3{}, &block.Body{}), errClaudeExt4Closing)
	_, err := sp.ProcessBlockProposal(&block.HeaderV3{}, []byte("h"), &block.Body{})
	require.ErrorIs(t, err, errClaudeExt4Closing)
	require.ErrorIs(t, mp.ProcessBlock(&block.MetaBlockV3{}, &block.Body{}, haveTime), errClaudeExt4Closing)
	require.ErrorIs(t, mp.CommitBlock(&block.MetaBlockV3{}, &block.Body{}), errClaudeExt4Closing)
	_, err = mp.ProcessBlockProposal(&block.MetaBlockV3{}, []byte("h"), &block.Body{})
	require.ErrorIs(t, err, errClaudeExt4Closing)

	// The settled-frontier move is skipped, not recorded as a window fault.
	owner.failure = vm.ErrDRWAExecution
	base.advanceNativeWindow(&block.HeaderV3{}, []byte("settled"))
	require.Empty(t, owner.faults)
	require.Zero(t, owner.entered)
}

// An open owner admits the work for its whole duration and releases it once.
func TestClaudeExt4OpenOwnerAdmitsAndReleasesBlockWork(t *testing.T) {
	owner := &claudeExt4GateOwner{}
	base := getDefaultBaseProcessor()
	base.drwaFinalityImport = &claudeExt4GateImport{owner}
	release, err := base.drwaNativeSaveScope()
	require.NoError(t, err)
	require.Equal(t, 1, owner.entered)
	require.Zero(t, owner.released)
	release()
	require.Equal(t, 1, owner.released)

	owner.failure = vm.ErrDRWAExecution
	base.advanceNativeWindow(&block.HeaderV3{Nonce: 3, Round: 4}, []byte("settled"))
	require.Len(t, owner.faults, 1)
	require.Equal(t, 2, owner.entered)
	require.Equal(t, 2, owner.released)
}

// Ordinary nodes (no DRWA import), DRWA imports without a native window and
// owners without the gate keep the upstream path: the scope admits with a
// no-op release and never refuses.
func TestClaudeExt4NativeSaveScopeIsNoOpWithoutGate(t *testing.T) {
	for name, bp := range map[string]*baseProcessor{
		"ordinary":       {},
		"no_window":      {drwaFinalityImport: &r17NoWindowImport{}},
		"window_no_gate": {drwaFinalityImport: &r17WindowImport{&r17WindowOwner{}}},
	} {
		release, err := bp.drwaNativeSaveScope()
		require.NoError(t, err, name)
		require.NotNil(t, release, name)
		release()
	}
	noNativeSaveRelease()
}

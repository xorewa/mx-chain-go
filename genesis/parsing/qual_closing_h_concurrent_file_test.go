package parsing

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/stretchr/testify/require"

	"github.com/multiversx/mx-chain-go/config"
)

// The loader's checks around the read (the file it opened is the file it
// inspected; size, identity and modification time are the same after the
// read) exist for a file that another process changes while the node starts.
// These tests run the real loader against a file that a second goroutine
// replaces, removes or touches as fast as it can, until the loader has met
// the change (no fixed time window). Whatever the interleaving,
// the loader may return only the pinned evidence or a refusal; it must never
// return other bytes. Which check refuses a given attempt depends on the
// interleaving and is not asserted.
func TestQualClosingProgrammeFileChangedWhileItIsRead(t *testing.T) {
	raw := qualStageARaw(t)
	other := append([]byte(nil), raw...)
	other[len(other)-1] ^= 1
	pin := fmt.Sprintf("%x", sha256.Sum256(raw))

	for _, hostile := range []struct {
		name string
		// step is one change by the other process; restore puts the pinned
		// file back.
		step func(path, spare string, turn int)
	}{
		{"replaced by another file of the same size", func(path, spare string, turn int) {
			content := raw
			if turn%2 == 0 {
				content = other
			}
			_ = os.WriteFile(spare, content, 0o600)
			_ = os.Rename(spare, path)
		}},
		{"removed and created again", func(path, spare string, turn int) {
			if turn%2 == 0 {
				_ = os.Remove(path)
				return
			}
			_ = os.WriteFile(spare, raw, 0o600)
			_ = os.Rename(spare, path)
		}},
		{"touched without a change of content", func(path, _ string, turn int) {
			at := time.Unix(1_700_000_000+int64(turn), 0)
			_ = os.Chtimes(path, at, at)
		}},
		{"grown and cut back", func(path, _ string, turn int) {
			if turn%2 == 0 {
				_ = os.WriteFile(path, append(append([]byte(nil), raw...), 1), 0o600)
				return
			}
			_ = os.WriteFile(path, raw, 0o600)
		}},
	} {
		t.Run(hostile.name, func(t *testing.T) {
			dir := t.TempDir()
			path, spare := filepath.Join(dir, "g6"), filepath.Join(dir, "spare")
			require.NoError(t, os.WriteFile(path, raw, 0o600))
			in := []config.DRWAInitialProgrammeInput{{Path: path, SHA256: pin}}
			stop := make(chan struct{})
			var turns atomic.Uint64
			var other sync.WaitGroup
			other.Add(1)
			go func() {
				defer other.Done()
				for turn := 0; ; turn++ {
					select {
					case <-stop:
						return
					default:
						hostile.step(path, spare, turn)
						turns.Add(1)
					}
				}
			}()
			// No wall-clock window (DEFECTS item 33: under load the other
			// process did not run once inside a fixed 400 ms and the test
			// failed by timing). The loader is run until it HAS met the
			// change - at least one refusal - and has run a minimum number
			// of loads against the changing file; the test fails only if
			// that has not happened within the cap of loads, which is far
			// beyond what any observed run needed.
			const minimumLoads, capLoads = 300, 3_000_000
			accepted, refused := 0, 0
			for loads := 0; refused == 0 || loads < minimumLoads; loads++ {
				require.Less(t, loads, capLoads, "the loader did not meet the change in %d loads (%d accepted; the other process made %d changes)",
					capLoads, accepted, turns.Load())
				out, err := LoadDRWAInitialProgrammeInputs(in, qualStageALimits(), &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b())
				// Let the other process run: on a loaded machine it may
				// otherwise not be scheduled between two loads.
				runtime.Gosched()
				if err != nil {
					refused++
					require.Nil(t, out)
					require.True(t, errors.Is(err, errInitialProgrammeFile) || errors.Is(err, os.ErrNotExist), "a refusal of the file, not another failure: %v", err)
					continue
				}
				accepted++
				require.Len(t, out, 1)
				require.Equal(t, raw, out[0].Raw(), "only the pinned bytes are ever accepted")
			}
			close(stop)
			other.Wait()
			require.Positive(t, refused, "the loader met the change at least once")
			require.Positive(t, turns.Load(), "the other process changed the file")
			t.Logf("%s: %d accepted, %d refused", hostile.name, accepted, refused)

			// Left alone again, the pinned file is accepted.
			require.NoError(t, os.WriteFile(path, raw, 0o600))
			out, err := LoadDRWAInitialProgrammeInputs(in, qualStageALimits(), &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b())
			require.NoError(t, err)
			require.Equal(t, raw, out[0].Raw())
		})
	}
}

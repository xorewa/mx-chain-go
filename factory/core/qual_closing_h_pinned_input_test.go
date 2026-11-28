package core

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// The reader of a pinned start-up input checks that the file it opened is the
// file it inspected and that its bytes are the pinned ones. These tests run
// the real reader against a file that a second goroutine replaces, removes or
// rewrites as fast as it can. Whatever the interleaving, it may return only
// the pinned bytes or a refusal; which check refuses is not asserted.
func TestQualClosingPinnedInputChangedWhileItIsRead(t *testing.T) {
	pinned := []byte("the pinned start-up input of this deployment\n")
	other := []byte("another start-up input of the very same size\n")
	require.Len(t, other, len(pinned))
	pin := sha256.Sum256(pinned)

	for _, hostile := range []struct {
		name string
		step func(path, spare string, turn int)
	}{
		{"replaced by another file of the same size", func(path, spare string, turn int) {
			content := pinned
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
			_ = os.WriteFile(spare, pinned, 0o600)
			_ = os.Rename(spare, path)
		}},
		{"rewritten in place", func(path, _ string, turn int) {
			content := pinned
			if turn%2 == 0 {
				content = other
			}
			_ = os.WriteFile(path, content, 0o600)
		}},
	} {
		t.Run(hostile.name, func(t *testing.T) {
			dir, err := filepath.EvalSymlinks(t.TempDir())
			require.NoError(t, err)
			path, spare := filepath.Join(dir, "input"), filepath.Join(dir, "spare")
			require.NoError(t, os.WriteFile(path, pinned, 0o600))
			raw, err := ReadDRWAPinnedStartupInput(path, pin, 4096)
			require.NoError(t, err)
			require.Equal(t, pinned, raw)

			stop := make(chan struct{})
			var writer sync.WaitGroup
			writer.Add(1)
			go func() {
				defer writer.Done()
				for turn := 0; ; turn++ {
					select {
					case <-stop:
						return
					default:
						hostile.step(path, spare, turn)
					}
				}
			}()
			accepted, refused := 0, 0
			deadline := time.Now().Add(400 * time.Millisecond)
			for time.Now().Before(deadline) {
				raw, err = ReadDRWAPinnedStartupInput(path, pin, 4096)
				if err != nil {
					refused++
					require.Nil(t, raw)
					continue
				}
				accepted++
				require.Equal(t, pinned, raw, "only the pinned bytes are ever returned")
			}
			close(stop)
			writer.Wait()
			require.Positive(t, refused, "the reader met the change at least once")
			t.Logf("%s: %d accepted, %d refused", hostile.name, accepted, refused)

			require.NoError(t, os.WriteFile(path, pinned, 0o600))
			raw, err = ReadDRWAPinnedStartupInput(path, pin, 4096)
			require.NoError(t, err)
			require.Equal(t, pinned, raw)
		})
	}
}

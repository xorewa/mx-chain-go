package parsing

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/stretchr/testify/require"
)

// The test descriptor delegates to a normal read-only fixture except for the
// specified ordinary operation error. Closing always releases the real file.
type qualF1ProgrammeDescriptor struct {
	*os.File
	statCalls     int
	readCalls     int
	closeCalls    int
	statFailureAt int
	readError     error
	statError     error
	closeError    error
}

func (f *qualF1ProgrammeDescriptor) Stat() (os.FileInfo, error) {
	f.statCalls++
	if f.statCalls == f.statFailureAt {
		return nil, f.statError
	}
	return f.File.Stat()
}

func (f *qualF1ProgrammeDescriptor) Read(p []byte) (int, error) {
	f.readCalls++
	if f.readError != nil {
		return 0, f.readError
	}
	return f.File.Read(p)
}

func (f *qualF1ProgrammeDescriptor) Close() error {
	f.closeCalls++
	if err := f.File.Close(); err != nil {
		return err
	}
	return f.closeError
}

func TestQualF1InitialProgrammeDescriptorErrors(t *testing.T) {
	raw := qualStageARaw(t)
	path := filepath.Join(t.TempDir(), "programme")
	require.NoError(t, os.WriteFile(path, raw, 0600))
	pin := fmt.Sprintf("%x", sha256.Sum256(raw))
	inputs := []config.DRWAInitialProgrammeInput{{Path: path, SHA256: pin}}
	readErr := errors.New("ordinary descriptor read unavailable")
	statErr := errors.New("ordinary descriptor metadata unavailable")
	closeErr := errors.New("ordinary descriptor close unavailable")
	for _, tc := range []struct {
		name          string
		statFailureAt int
		readError     error
		statError     error
		closeError    error
		wantError     error
		wantStats     int
		wantRead      bool
	}{
		{name: "success", wantStats: 2, wantRead: true},
		{name: "opened descriptor stat", statFailureAt: 1, statError: statErr, wantError: errInitialProgrammeFile, wantStats: 1},
		{name: "read", readError: readErr, wantError: readErr, wantStats: 2, wantRead: true},
		{name: "post-read stat", statFailureAt: 2, statError: statErr, wantError: statErr, wantStats: 2, wantRead: true},
		{name: "close", closeError: closeErr, wantError: closeErr, wantStats: 2, wantRead: true},
		{name: "read error precedes stat and close errors", statFailureAt: 2, readError: readErr, statError: statErr, closeError: closeErr, wantError: readErr, wantStats: 2, wantRead: true},
		{name: "stat error precedes close error", statFailureAt: 2, statError: statErr, closeError: closeErr, wantError: statErr, wantStats: 2, wantRead: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var descriptor *qualF1ProgrammeDescriptor
			open := func(p string) (initialProgrammeFile, error) {
				require.Equal(t, path, p)
				require.Nil(t, descriptor)
				f, err := os.Open(p)
				require.NoError(t, err)
				t.Cleanup(func() {
					if descriptor.closeCalls == 0 {
						require.NoError(t, f.Close())
					}
				})
				descriptor = &qualF1ProgrammeDescriptor{
					File: f, statFailureAt: tc.statFailureAt,
					readError: tc.readError, statError: tc.statError, closeError: tc.closeError,
				}
				return descriptor, nil
			}
			evidence, err := loadDRWAInitialProgrammeInputs(inputs, qualStageALimits(), &marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b(), open)
			require.NotNil(t, descriptor)
			require.Equal(t, 1, descriptor.closeCalls)
			require.Equal(t, tc.wantStats, descriptor.statCalls)
			require.Equal(t, tc.wantRead, descriptor.readCalls > 0)
			if tc.wantError != nil {
				require.Same(t, tc.wantError, err)
				require.Nil(t, evidence)
				return
			}
			require.NoError(t, err)
			require.Len(t, evidence, 1)
			require.Equal(t, raw, evidence[0].Raw())
			source, digest := evidence[0].Source()
			require.Equal(t, path, source)
			require.Equal(t, pin, digest)
		})
	}
}

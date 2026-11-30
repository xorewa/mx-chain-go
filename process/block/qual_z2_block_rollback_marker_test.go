package block

import (
	"errors"
	"testing"
)

func TestQualZ2BlockRollbackErrorMarker(t *testing.T) {
	cause := errors.New("sample reporting error")
	wrapped := blockRollbackFailure{error: cause}
	var marker interface{ BlockRollbackFailed() }
	if errors.As(cause, &marker) {
		t.Fatal("ordinary error must not carry the rollback marker")
	}
	if !errors.As(wrapped, &marker) {
		t.Fatal("wrapped rollback error must expose its marker")
	}
	marker.BlockRollbackFailed()
	if !errors.Is(wrapped, cause) || errors.Unwrap(wrapped) != cause {
		t.Fatal("marking must preserve the exact underlying error")
	}
}

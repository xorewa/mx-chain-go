//go:build !drwa_d16_qualification || !linux

package node

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestQualX59R8OrdinaryReceiptHasNoSink(t *testing.T) {
	require.Nil(t, newD16ReceiptSink("observer1", "", "/ordinary"))
}

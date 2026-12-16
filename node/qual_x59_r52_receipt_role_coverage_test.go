//go:build drwa_d16_qualification && linux

package node

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestQualX59R52NativeReceiptRoleGrammar(t *testing.T) {
	for _, tc := range []struct {
		role string
		want bool
	}{
		{"validator0", true},
		{"observer123456", true},
		{"worker1", false},
		{"validator", false},
		{"observer1234567", false},
		{"validator/0", false},
	} {
		t.Run(tc.role, func(t *testing.T) {
			require.Equal(t, tc.want, validD16ReceiptRole(tc.role))
		})
	}
}

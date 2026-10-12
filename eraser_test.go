package encoder

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestEraser(t *testing.T) {
	encoder := NewEncoder()

	err := encoder.Close()
	require.NoError(t, err)
}

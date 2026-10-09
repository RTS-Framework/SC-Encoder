package encoder

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestMutator(t *testing.T) {
	encoder := NewEncoder()

	input := []byte("hello mutator")

	t.Run("with key", func(t *testing.T) {
		key := encoder.randBytes(16)

		output := encoder.mutate(input, key)
		require.NotEmpty(t, output)
		t.Log(output)
		t.Log(string(output))
	})

	t.Run("without key", func(t *testing.T) {
		output := encoder.mutate(input, nil)
		require.NotEmpty(t, output)
		t.Log(output)
		t.Log(string(output))
	})

	err := encoder.Close()
	require.NoError(t, err)
}

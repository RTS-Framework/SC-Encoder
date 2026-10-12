package encoder

import (
	"embed"
	"encoding/base64"
)

// just for prevent [import _ "embed"] :)
var _ embed.FS

// The role of the mutator is to mutate shellcode
// for adjust(usually decrease) the entropy.
var (
	//go:embed mutator/dist/mutator_x86.bin
	defaultMutatorX86 []byte

	//go:embed mutator/dist/mutator_x64.bin
	defaultMutatorX64 []byte
)

// for setup custom mutator method.
func (enc *Encoder) mutate(input, key []byte) []byte {
	// reserved argument
	_ = key
	return []byte(base64.StdEncoding.EncodeToString(input))
}

func (enc *Encoder) getMutatorX86() []byte {
	if len(enc.opts.MutatorX86) > 0 {
		return enc.opts.MutatorX86
	}
	return defaultMutatorX86
}

func (enc *Encoder) getMutatorX64() []byte {
	if len(enc.opts.MutatorX64) > 0 {
		return enc.opts.MutatorX64
	}
	return defaultMutatorX64
}

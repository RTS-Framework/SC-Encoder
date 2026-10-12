package encoder

import (
	"embed"
)

// just for prevent [import _ "embed"] :)
var _ embed.FS

// The role of the eraser is to erase loader and shellcode.
var (
	//go:embed eraser/dist/eraser_x86.bin
	defaultEraserX86 []byte

	//go:embed eraser/dist/eraser_x64.bin
	defaultEraserX64 []byte
)

func (enc *Encoder) getEraserX86() []byte {
	if len(enc.opts.EraserX86) > 0 {
		return enc.opts.EraserX86
	}
	return defaultEraserX86
}

func (enc *Encoder) getEraserX64() []byte {
	if len(enc.opts.EraserX64) > 0 {
		return enc.opts.EraserX64
	}
	return defaultEraserX64
}

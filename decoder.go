package encoder

import (
	"bytes"
	"embed"
	"errors"
	"fmt"
	"math"
	"text/template"
)

// just for prevent [import _ "embed"] :)
var _ embed.FS

// The role of the decoder is to eliminate the instruction
// sequence features as much as possible.
var (
	//go:embed decoder/decoder_x86.asm
	defaultDecoderX86 string

	//go:embed decoder/decoder_x64.asm
	defaultDecoderX64 string
)

type decoderCtx struct {
	// for replace registers
	Reg  map[string]string
	RegV map[string]string
	RegN map[string]string

	// xor with key
	Imm map[string]any

	// unshuffle seed and xor key
	Seed any
	Key  any

	// for prevent continuous 0x00
	NumLoopStub  int32
	NumLoopMaskA int32
	NumLoopMaskB int32

	// T + A = S
	OffsetT int32
	OffsetA int32
	OffsetS int32
}

func (enc *Encoder) addDecoder(input []byte) ([]byte, error) {
	if len(input) == 0 {
		return nil, errors.New("add decoder with empty input")
	}
	var decoder string
	switch enc.arch {
	case 32:
		decoder = enc.getDecoderX86()
	case 64:
		decoder = enc.getDecoderX64()
	}
	asm, body, err := enc.buildDecoder(decoder, input)
	if err != nil {
		return nil, err
	}
	inst, err := enc.assemble(asm)
	if err != nil {
		return nil, err
	}
	return append(inst, body...), nil
}

func (enc *Encoder) buildDecoder(decoder string, input []byte) (string, []byte, error) {
	// parse decoder template
	tpl, err := template.New("decoder").Funcs(template.FuncMap{
		"db":  toDB,
		"hex": toHex,
		"iji": enc.insertJunkInst,
		"ijs": enc.insertJunkInstShort,
	}).Parse(decoder)
	if err != nil {
		return "", nil, fmt.Errorf("invalid decoder template: %s", err)
	}
	// generate seed for shuffle body data
	// generate key for xor immediate value map.
	var (
		seed any
		key  any
	)
	switch enc.arch {
	case 32:
		seed = enc.rand.Uint32()
		key = enc.rand.Uint32()
	case 64:
		seed = enc.rand.Uint64()
		key = enc.rand.Uint64()
	}
	// shuffle input and store transformed seed
	body, seed := enc.shuffle(input, seed)
	unshuffled := enc.unshuffle(body, seed)
	if !bytes.Equal(unshuffled, input) {
		panic("incorrect unshuffled data")
	}
	// generate loop value
	numLoopMaskA := enc.rand.Int31()
	numLoopMaskB := enc.rand.Int31()
	numLoopStub := int32(len(input)-1) ^ numLoopMaskA ^ numLoopMaskB // #nosec G115
	// generate offset for calculate rip
	offsetT := enc.rand.Int31n(math.MaxInt32 >> 12)
	offsetA := enc.rand.Int31n(math.MaxInt32 >> 10)
	offsetS := offsetT + offsetA
	// build context
	ctx := decoderCtx{
		Reg:  enc.buildRandomRegisterMap(),
		RegV: enc.buildVolatileRegisterMap(),
		RegN: enc.buildNonvolatileRegisterMap(),

		Imm: enc.buildImmediateValueMap(key),

		Seed: seed,
		Key:  key,

		NumLoopStub:  numLoopStub,
		NumLoopMaskA: numLoopMaskA,
		NumLoopMaskB: numLoopMaskB,

		OffsetT: offsetT,
		OffsetA: offsetA,
		OffsetS: offsetS,
	}
	// build source from template and assemble it
	buf := bytes.NewBuffer(make([]byte, 0, 512))
	err = tpl.Execute(buf, &ctx)
	if err != nil {
		return "", nil, fmt.Errorf("failed to build decoder source: %s", err)
	}
	decoder = buf.String()
	// update context
	enc.ctx.Decoder = decoder
	return decoder, body, nil
}

func (enc *Encoder) getDecoderX86() string {
	if enc.opts.DecoderX86 != "" {
		return enc.opts.DecoderX86
	}
	return defaultDecoderX86
}

func (enc *Encoder) getDecoderX64() string {
	if enc.opts.DecoderX64 != "" {
		return enc.opts.DecoderX64
	}
	return defaultDecoderX64
}

func (enc *Encoder) shuffle(data []byte, seed any) ([]byte, any) {
	data = bytes.Clone(data)
	var advanced any
	switch enc.arch {
	case 32:
		seed := seed.(uint32)
		for i := 1; i < len(data); i++ {
			j := (seed >> 3) % uint32(i+1)
			t := data[i]
			data[i] = data[j]
			data[j] = t
			seed = lcg32(seed)
		}
		advanced = seed
	case 64:
		seed := seed.(uint64)
		for i := 1; i < len(data); i++ {
			j := (seed >> 3) % uint64(i+1)
			t := data[i]
			data[i] = data[j]
			data[j] = t
			seed = lcg64(seed)
		}
		advanced = seed
	}
	return data, advanced
}

func (enc *Encoder) unshuffle(data []byte, seed any) []byte {
	data = bytes.Clone(data)
	switch enc.arch {
	case 32:
		seed := seed.(uint32)
		for i := len(data) - 1; i > 0; i-- {
			seed = reverseLCG32(seed)
			j := (seed >> 3) % uint32(i+1)
			t := data[i]
			data[i] = data[j]
			data[j] = t
		}
	case 64:
		seed := seed.(uint64)
		for i := len(data) - 1; i > 0; i-- {
			seed = reverseLCG64(seed)
			j := (seed >> 3) % uint64(i+1)
			t := data[i]
			data[i] = data[j]
			data[j] = t
		}
	}
	return data
}

func (enc *Encoder) buildImmediateValueMap(key any) map[string]any {
	imm := make(map[string]any)
	switch enc.arch {
	case 32:
		for _, item := range []struct {
			key string
			val uint32
		}{
			{"Mul", 0xFEE058C5},
			{"Inc", 0x25D60FE5},
		} {
			imm[item.key] = item.val ^ key.(uint32)
		}
	case 64:
		for _, item := range []struct {
			key string
			val uint64
		}{
			{"Mul", 0xC097EF87329E28A5},
			{"Inc", 0x9995B5B621535015},
		} {
			imm[item.key] = item.val ^ key.(uint64)
		}
	}
	return imm
}

func lcg32(seed uint32) uint32 {
	return seed*0x19660D + 0x3C6EF35F
}

func lcg64(seed uint64) uint64 {
	return seed*0x5851F42D4C957F2D + 0x14057B7EF767814F
}

func reverseLCG32(seed uint32) uint32 {
	return seed*0xFEE058C5 + 0x25D60FE5
}

func reverseLCG64(seed uint64) uint64 {
	return seed*0xC097EF87329E28A5 + 0x9995B5B621535015
}

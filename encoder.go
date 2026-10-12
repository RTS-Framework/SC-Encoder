package encoder

import (
	cr "crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand"
	"strings"
	"sync"
	"time"

	"github.com/For-ACGN/go-keystone"
)

// DefaultKeySize is the key size that will be generated for mutator.
const DefaultKeySize = 32

// Encoder is a simple shellcode encoder.
type Encoder struct {
	rand *rand.Rand

	// assembler engine
	ase32 *keystone.Engine
	ase64 *keystone.Engine

	// context arguments
	arch int
	opts *Options

	// save and restore context
	contextSeq []int

	// returned context data
	ctx *Context

	mu sync.Mutex
}

// Options contains options about encode shellcode.
type Options struct {
	// the number of iterator about decoder, if it is zero, it will be random.
	NumIterate uint `toml:"num_iterate" json:"num_iterate"`

	// the size of the junk instruction at tail.
	NumTailInst uint `toml:"num_tail_inst" json:"num_tail_inst"`

	// only use the decoder, not use the loader for enable more feature.
	MinifyMode bool `toml:"minify_mode" json:"minify_mode"`

	// save and restore context after call shellcode.
	SaveContext bool `toml:"save_context" json:"save_context"`

	// erase loader instruction and shellcode after call it.
	// if MinifyMode is enabled, it will be ignored.
	SelfErasing bool `toml:"self_erasing" json:"self_erasing"`

	// disable iterator about decoder.
	NoIterator bool `toml:"no_iterator" json:"no_iterator"`

	// disable junk instruction.
	NoJunkCode bool `toml:"no_junk_code" json:"no_junk_code"`

	// specify a random seed for encoder.
	RandSeed int64 `toml:"rand_seed" json:"rand_seed"`

	// specify key size for loader and mutator.
	KeySize uint `toml:"key_size" json:"key_size"`

	// specify the x86 decoder template.
	DecoderX86 string `toml:"decoder_x86" json:"decoder_x86"`

	// specify the x64 decoder template.
	DecoderX64 string `toml:"decoder_x64" json:"decoder_x64"`

	// specify the x86 loader template.
	LoaderX86 string `toml:"loader_x86" json:"loader_x86"`

	// specify the x64 loader template.
	LoaderX64 string `toml:"loader_x64" json:"loader_x64"`

	// specify the x86 mutator instruction.
	MutatorX86 []byte `toml:"mutator_x86" json:"mutator_x86"`

	// specify the x64 mutator instruction.
	MutatorX64 []byte `toml:"mutator_x64" json:"mutator_x64"`

	// specify the x86 eraser instruction.
	EraserX86 []byte `toml:"eraser_x86" json:"eraser_x86"`

	// specify the x64 eraser instruction.
	EraserX64 []byte `toml:"eraser_x64" json:"eraser_x64"`

	// specify the x86 junk code templates.
	JunkCodeX86 []string `toml:"junk_code_x86" json:"junk_code_x86"`

	// specify the x64 junk code templates.
	JunkCodeX64 []string `toml:"junk_code_x64" json:"junk_code_x64"`
}

// Context contains the output and context data in Encode.
type Context struct {
	Output  []byte `json:"output"`
	Size    uint32 `json:"size"`
	Seed    int64  `json:"seed"`
	Key     string `json:"key"`
	NumIter int    `json:"num_iter"`
	Decoder string `json:"decoder"`
	Loader  string `json:"loader"`
}

// NewEncoder is used to create a simple shellcode encoder.
func NewEncoder() *Encoder {
	var seed int64
	buf := make([]byte, 8)
	_, err := cr.Read(buf)
	if err == nil {
		seed = int64(binary.LittleEndian.Uint64(buf)) // #nosec G115
	} else {
		seed = time.Now().UnixNano()
	}
	encoder := Encoder{
		rand: rand.New(rand.NewSource(seed)), // #nosec
	}
	return &encoder
}

// Encode is used to encode input shellcode to a unique shellcode.
func (enc *Encoder) Encode(shellcode []byte, arch int, opts *Options) (ctx *Context, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = errors.New(fmt.Sprint(r))
		}
	}()
	if len(shellcode) == 0 {
		return nil, errors.New("empty shellcode")
	}
	switch arch {
	case 32, 64:
	default:
		return nil, fmt.Errorf("unsupported architecture: %d", arch)
	}
	if opts == nil {
		opts = new(Options)
	}
	enc.mu.Lock()
	defer enc.mu.Unlock()
	enc.arch = arch
	enc.opts = opts
	// initialize keystone engine
	err = enc.initAssembler()
	if err != nil {
		return nil, fmt.Errorf("failed to initialize assembler: %s", err)
	}
	// set random seed
	seed := opts.RandSeed
	if seed == 0 {
		buf := make([]byte, 8)
		_, err = cr.Read(buf)
		if err == nil {
			seed = int64(binary.LittleEndian.Uint64(buf)) // #nosec G115
		} else {
			seed = enc.rand.Int63()
		}
	}
	// forced zeroing of the sign bit
	if seed < 0 {
		seed = seed & 0x7FFFFFFFFFFFFFFF
	}
	enc.rand.Seed(seed)
	// build encode context for test and debug
	ctx = &Context{
		Seed: seed,
	}
	enc.ctx = ctx
	// encode the raw shellcode and add loader
	output, err := enc.addLoader(shellcode)
	if err != nil {
		return nil, err
	}
	// insert mini decoder at the prefix
	output, err = enc.addDecoder(output)
	if err != nil {
		return nil, err
	}
	// iterate the encoding of the pre-decoder and part of the shellcode
	numIter := int(opts.NumIterate)
	if numIter < 1 {
		numIter = 2 + enc.rand.Intn(4)
	}
	if opts.NoIterator {
		numIter = 0
	}
	ctx.NumIter = numIter
	for i := 0; i < numIter; i++ {
		output, err = enc.addDecoder(output)
		if err != nil {
			return nil, err
		}
	}
	// padding junk code at the tail
	if !opts.NoJunkCode {
		times := 8 + enc.rand.Intn((numIter+1)*4)
		size := enc.rand.Intn(16 * times)
		output = append(output, enc.randBytes(size)...)
	}
	// append garbage data to tail for prevent brute-force
	output = append(output, enc.randBytes(int(opts.NumTailInst))...)
	// append garbage data to the output shellcode prefix
	output = append(enc.buildJunkInst(false), output...)
	// update context
	ctx.Output = output
	ctx.Size = uint32(len(output))
	return ctx, nil
}

func (enc *Encoder) initAssembler() error {
	var (
		ase *keystone.Engine
		err error
	)
	switch enc.arch {
	case 32:
		if enc.ase32 != nil {
			return nil
		}
		ase, err = keystone.NewEngine(keystone.ARCH_X86, keystone.MODE_32)
		if err != nil {
			return err
		}
		enc.ase32 = ase
	case 64:
		if enc.ase64 != nil {
			return nil
		}
		ase, err = keystone.NewEngine(keystone.ARCH_X86, keystone.MODE_64)
		if err != nil {
			return err
		}
		enc.ase64 = ase
	default:
		panic("unreachable code")
	}
	return ase.Option(keystone.OPT_SYNTAX, keystone.OPT_SYNTAX_INTEL)
}

func (enc *Encoder) assemble(src string) ([]byte, error) {
	if strings.Contains(src, "<no value>") {
		return nil, errors.New("invalid register in assembly source")
	}
	if strings.Contains(src, "<nil>") {
		return nil, errors.New("invalid usage in assembly source")
	}
	switch enc.arch {
	case 32:
		return enc.ase32.Assemble(src, 0)
	case 64:
		return enc.ase64.Assemble(src, 0)
	default:
		panic("unreachable code")
	}
}

func (enc *Encoder) randBytes(n int) []byte {
	buf := make([]byte, n)
	_, _ = enc.rand.Read(buf)
	return buf
}

// Close is used to close shellcode encoder.
func (enc *Encoder) Close() error {
	if enc.ase32 != nil {
		err := enc.ase32.Close()
		if err != nil {
			return err
		}
		enc.ase32 = nil
	}
	if enc.ase64 != nil {
		err := enc.ase64.Close()
		if err != nil {
			return err
		}
		enc.ase64 = nil
	}
	return nil
}

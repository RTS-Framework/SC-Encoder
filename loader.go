package encoder

import (
	"bytes"
	"embed"
	"encoding/hex"
	"fmt"
	"text/template"
)

// just for prevent [import _ "embed"] :)
var _ embed.FS

// The role of the loader is used to recover and execute the shellcode
// without destroying the CPU context, erase the loader before execution
// and erase the shellcode after execution.
var (
	//go:embed loader/loader_x86.asm
	defaultLoaderX86 string

	//go:embed loader/loader_x64.asm
	defaultLoaderX64 string
)

type loaderCtx struct {
	SaveContext    []byte
	RestoreContext []byte

	MutatorStub []byte
	EraserStub  []byte
	KeyStub     []byte

	MutatorSize int
	EraserSize  int
	KeySize     int
	BodySize    int

	EraseBody bool
}

func (enc *Encoder) addLoader(shellcode []byte) ([]byte, error) {
	if enc.opts.MinifyMode {
		return shellcode, nil
	}
	var loader string
	switch enc.arch {
	case 32:
		loader = enc.getLoaderX86()
	case 64:
		loader = enc.getLoaderX64()
	}
	asm, body, err := enc.buildLoader(loader, shellcode)
	if err != nil {
		return nil, err
	}
	inst, err := enc.assemble(asm)
	if err != nil {
		return nil, err
	}
	return append(inst, body...), nil
}

func (enc *Encoder) buildLoader(loader string, shellcode []byte) (string, []byte, error) {
	// parse loader template
	tpl, err := template.New("loader").Funcs(template.FuncMap{
		"db":  toDB,
		"hex": toHex,
		"iji": enc.insertJunkInst,
		"ijs": enc.insertJunkInstShort,
	}).Parse(loader)
	if err != nil {
		return "", nil, fmt.Errorf("invalid loader template: %s", err)
	}
	// select mutator and eraser
	var (
		mutator []byte
		eraser  []byte
	)
	switch enc.arch {
	case 32:
		mutator = enc.getMutatorX86()
		eraser = enc.getEraserX86()
	case 64:
		mutator = enc.getMutatorX64()
		eraser = enc.getEraserX64()
	}
	// append instructions for "IV" about encoder
	shellcode = append(enc.buildJunkInst(false), shellcode...)
	// append instructions to tail for prevent brute-force
	tail := enc.randBytes(64 + len(shellcode)/40)
	shellcode = append(shellcode, tail...)
	// generate key for mutator
	keySize := enc.opts.KeySize
	if keySize == 0 {
		keySize = DefaultKeySize
	}
	key := enc.randBytes(int(keySize))
	// mutate raw shellcode with key
	body := enc.mutate(shellcode, key)
	// build loader context for template
	ctx := loaderCtx{
		MutatorStub: mutator,
		EraserStub:  eraser,
		KeyStub:     key,

		MutatorSize: len(mutator),
		EraserSize:  len(eraser),
		KeySize:     len(key),
		BodySize:    len(body),

		EraseBody: enc.opts.SelfErasing,
	}
	if enc.opts.SaveContext {
		ctx.SaveContext = enc.saveContext()
		ctx.RestoreContext = enc.restoreContext()
	}
	// build source from template and assemble it
	buf := bytes.NewBuffer(make([]byte, 0, 4096))
	err = tpl.Execute(buf, &ctx)
	if err != nil {
		return "", nil, fmt.Errorf("failed to build loader source: %s", err)
	}
	loader = buf.String()
	// update context
	enc.ctx.Key = hex.EncodeToString(key)
	enc.ctx.Loader = loader
	return loader, body, nil
}

func (enc *Encoder) getLoaderX86() string {
	if enc.opts.LoaderX86 != "" {
		return enc.opts.LoaderX86
	}
	return defaultLoaderX86
}

func (enc *Encoder) getLoaderX64() string {
	if enc.opts.LoaderX64 != "" {
		return enc.opts.LoaderX64
	}
	return defaultLoaderX64
}

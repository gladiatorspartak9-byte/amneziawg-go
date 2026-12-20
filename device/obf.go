package device

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const maxObfChainLength = 16 * 1024

func parseObfLen(val string) (int, error) {
	length, err := strconv.Atoi(strings.TrimSpace(val))
	if err != nil {
		return 0, err
	}
	if length < 0 {
		return 0, fmt.Errorf("length must not be negative, got %d", length)
	}
	if length > maxObfChainLength {
		return 0, fmt.Errorf("length %d exceeds the maximum obfuscation length %d", length, maxObfChainLength)
	}
	return length, nil
}

type obfBuilder func(val string) (obf, error)

var obfBuilders = map[string]obfBuilder{
	"b":  newBytesObf,
	"t":  newTimestampObf,
	"r":  newRandObf,
	"rc": newRandCharObf,
	"rd": newRandDigitsObf,
	"d":  newDataObf,
	"ds": newDataStringObf,
	"dz": newDataSizeObf,
}

type obf interface {
	Obfuscate(dst, src []byte)
	Deobfuscate(dst, src []byte) bool
	ObfuscatedLen(srcLen int) int
	DeobfuscatedLen(srcLen int) int
}

type obfChain struct {
	Spec string
	obfs []obf
}

func newObfChain(spec string) (*obfChain, error) {
	var (
		obfs []obf
		errs []error
	)

	remaining := spec[:]
	for {
		start := strings.IndexByte(remaining, '<')
		if start == -1 {
			break
		}

		end := strings.IndexByte(remaining[start:], '>')
		if end == -1 {
			return nil, errors.New("missing enclosing >")
		}
		end += start

		tag := remaining[start+1 : end]
		parts := strings.Fields(tag)
		if len(parts) == 0 {
			errs = append(errs, errors.New("empty tag"))
			remaining = remaining[end+1:]
			continue
		}
		if len(parts) > 2 {
			errs = append(errs, fmt.Errorf("tag <%s> has too many arguments", tag))
			remaining = remaining[end+1:]
			continue
		}

		key := parts[0]
		builder, ok := obfBuilders[key]
		if !ok {
			errs = append(errs, fmt.Errorf("unknown tag <%s>", key))
			remaining = remaining[end+1:]
			continue
		}

		val := ""
		if len(parts) > 1 {
			val = parts[1]
		}

		o, err := builder(val)
		if err != nil {
			errs = append(errs, fmt.Errorf("failed to build <%s>: %w", key, err))
			remaining = remaining[end+1:]
			continue
		}

		obfs = append(obfs, o)
		remaining = remaining[end+1:]
	}

	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	if len(obfs) == 0 {
		return nil, nil
	}

	chain := &obfChain{
		Spec: spec,
		obfs: obfs,
	}
	if length := chain.ObfuscatedLen(MessageInitiationSize); length > maxObfChainLength {
		return nil, fmt.Errorf("obfuscation chain length %d exceeds maximum %d", length, maxObfChainLength)
	}
	return chain, nil
}

func (c *obfChain) Obfuscate(dst, src []byte) {
	if c == nil {
		return
	}
	if length := c.ObfuscatedLen(len(src)); length < 0 || len(dst) < length {
		return
	}
	written := 0
	for _, o := range c.obfs {
		obfLen := o.ObfuscatedLen(len(src))
		o.Obfuscate(dst[written:written+obfLen], src)
		written += obfLen
	}
}

func (c *obfChain) Deobfuscate(dst, src []byte) bool {
	if c == nil {
		return len(src) == 0
	}
	fixedLen := c.ObfuscatedLen(0)
	if fixedLen < 0 || len(src) < fixedLen {
		return false
	}
	dynamicLen := len(src) - fixedLen
	expectedDstLen := c.DeobfuscatedLen(len(src))
	if expectedDstLen < 0 || len(dst) < expectedDstLen {
		return false
	}

	written, read := 0, 0
	for _, o := range c.obfs {
		deobfLen := o.DeobfuscatedLen(dynamicLen)
		obfLen := o.ObfuscatedLen(deobfLen)
		if deobfLen < 0 || obfLen < 0 ||
			written > len(dst)-deobfLen || read > len(src)-obfLen {
			return false
		}
		if !o.Deobfuscate(dst[written:written+deobfLen], src[read:read+obfLen]) {
			return false
		}
		written += deobfLen
		read += obfLen
	}
	return read == len(src) && written == expectedDstLen
}

func (c *obfChain) ObfuscatedLen(n int) int {
	total := 0
	for _, o := range c.obfs {
		total += o.ObfuscatedLen(n)
	}
	return total
}

func (c *obfChain) DeobfuscatedLen(n int) int {
	if c == nil || n < c.ObfuscatedLen(0) {
		return 0
	}
	dynamicLen := n - c.ObfuscatedLen(0)

	total := 0
	for _, o := range c.obfs {
		total += o.DeobfuscatedLen(dynamicLen)
	}
	return total
}

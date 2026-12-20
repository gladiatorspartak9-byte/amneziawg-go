/* SPDX-License-Identifier: MIT */

package device

import (
	"encoding/hex"
	"strconv"
	"testing"
)

func TestObfuscationLengthLimits(t *testing.T) {
	if got, err := parseObfLen(strconv.Itoa(maxObfChainLength)); err != nil || got != maxObfChainLength {
		t.Fatalf("parseObfLen(max) = %d, %v", got, err)
	}
	if _, err := parseObfLen(strconv.Itoa(maxObfChainLength + 1)); err == nil {
		t.Fatal("parseObfLen accepted a value above the configured limit")
	}

	tooLargeBytes := hex.EncodeToString(make([]byte, maxObfChainLength+1))
	if _, err := newBytesObf(tooLargeBytes); err == nil {
		t.Fatal("newBytesObf accepted a value above the configured limit")
	}

	chainSpec := "<r " + strconv.Itoa(maxObfChainLength/2+1) + "><r " + strconv.Itoa(maxObfChainLength/2+1) + ">"
	if _, err := newObfChain(chainSpec); err == nil {
		t.Fatal("newObfChain accepted a chain above the configured limit")
	}
}

func TestObfuscationRejectsMalformedTags(t *testing.T) {
	if _, err := newObfChain("<r 8 extra>"); err == nil {
		t.Fatal("newObfChain accepted unexpected tag arguments")
	}
}

func TestDeobfuscateRejectsTruncatedInput(t *testing.T) {
	chain, err := newObfChain("<r 8>")
	if err != nil {
		t.Fatalf("newObfChain: %v", err)
	}
	if chain.Deobfuscate(nil, []byte{1}) {
		t.Fatal("Deobfuscate accepted input shorter than the fixed obfuscation prefix")
	}
}

func TestDataStringDeobfuscateRejectsInvalidBase64(t *testing.T) {
	obf := &dataStringObf{}
	if obf.Deobfuscate(make([]byte, 3), []byte("%%%")) {
		t.Fatal("dataStringObf accepted invalid base64")
	}
}

func TestRandomObfuscatorsValidateASCII(t *testing.T) {
	chars := &randCharObf{length: 2}
	if chars.Deobfuscate(nil, []byte{0xc3, 0xa9}) {
		t.Fatal("randCharObf accepted non-ASCII letters")
	}
	if chars.Deobfuscate(nil, []byte{'a'}) {
		t.Fatal("randCharObf accepted a truncated prefix")
	}

	digits := &randDigitObf{length: 2}
	if digits.Deobfuscate(nil, []byte{0xb2, '2'}) {
		t.Fatal("randDigitObf accepted non-ASCII digits")
	}
	if digits.Deobfuscate(nil, []byte{'1'}) {
		t.Fatal("randDigitObf accepted a truncated prefix")
	}
}

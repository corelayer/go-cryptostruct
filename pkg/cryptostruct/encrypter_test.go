/*
 * Copyright 2024 CoreLayer BV
 *
 *    Licensed under the Apache License, Version 2.0 (the "License");
 *    you may not use this file except in compliance with the License.
 *    You may obtain a copy of the License at
 *
 *        http://www.apache.org/licenses/LICENSE-2.0
 *
 *    Unless required by applicable law or agreed to in writing, software
 *    distributed under the License is distributed on an "AS IS" BASIS,
 *    WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *    See the License for the specific language governing permissions and
 *    limitations under the License.
 */

package cryptostruct

import (
	"encoding/hex"
	"testing"
)

func TestEncrypterTransformSimple(t *testing.T) {
	masterKey := hex.EncodeToString([]byte("masterKey"))
	input := plainSimple{Name: "secret", Plain: "public", Count: 42}

	for _, cs := range []string{"AES_256_GCM", "CHACHA20_POLY1305"} {
		t.Run(cs, func(t *testing.T) {
			p, err := NewCryptoParams(cs)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			out, err := NewEncrypter(masterKey, p, input.GetTransformConfig()).Transform(input)
			if err != nil {
				t.Fatalf("Transform returned error: %v", err)
			}

			secure, ok := out.(secureSimple)
			if !ok {
				t.Fatalf("Transform returned %T, want secureSimple", out)
			}

			// Non-secure field is copied verbatim.
			if secure.Plain != "public" {
				t.Errorf("Plain = %q, want %q", secure.Plain, "public")
			}
			// Secure fields are replaced with non-empty hex ciphertext.
			if secure.Name == "" || secure.Name == "secret" {
				t.Errorf("Name was not encrypted: %q", secure.Name)
			}
			if _, err := hex.DecodeString(secure.Name); err != nil {
				t.Errorf("encrypted Name is not valid hex: %v", err)
			}
			if secure.Count == "" {
				t.Error("Count was not encrypted")
			}
			// CryptoParams are stamped onto the output.
			if secure.CryptoParams.CipherSuite != cs {
				t.Errorf("CryptoParams.CipherSuite = %q, want %q", secure.CryptoParams.CipherSuite, cs)
			}
			if secure.CryptoParams.Nonce == "" {
				t.Error("CryptoParams.Nonce is empty")
			}
		})
	}
}

func TestEncryptHelperUsesRawKey(t *testing.T) {
	// The package-level Encrypt helper hex-encodes the raw key internally, so it
	// takes the un-encoded key string.
	input := plainSimple{Name: "secret", Plain: "public", Count: 7}
	p, err := NewCryptoParams("AES_256_GCM")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	out, err := Encrypt("masterKey", p, input)
	if err != nil {
		t.Fatalf("Encrypt returned error: %v", err)
	}
	if _, ok := out.(secureSimple); !ok {
		t.Fatalf("Encrypt returned %T, want secureSimple", out)
	}
}

func TestEncrypterTransformInvalidKey(t *testing.T) {
	input := plainSimple{Name: "secret", Plain: "public", Count: 1}
	p, err := NewCryptoParams("AES_256_GCM")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// A non-hex master key must surface as an error, not a panic.
	if _, err := NewEncrypter("nothex!!", p, input.GetTransformConfig()).Transform(input); err == nil {
		t.Error("expected error for invalid hex master key, got nil")
	}
}

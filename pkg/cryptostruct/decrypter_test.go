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
	"reflect"
	"testing"
)

// encryptSimple is a helper that encrypts a plainSimple with the low-level API.
func encryptSimple(t *testing.T, masterKey, cipherSuite string, in plainSimple) secureSimple {
	t.Helper()
	p, err := NewCryptoParams(cipherSuite)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	out, err := NewEncrypter(masterKey, p, in.GetTransformConfig()).Transform(in)
	if err != nil {
		t.Fatalf("encrypt failed: %v", err)
	}
	return out.(secureSimple)
}

func TestRoundTripSimple(t *testing.T) {
	masterKey := hex.EncodeToString([]byte("masterKey"))
	input := plainSimple{Name: "secret", Plain: "public", Count: 130586}

	for _, cs := range []string{"AES_256_GCM", "CHACHA20_POLY1305"} {
		t.Run(cs, func(t *testing.T) {
			encrypted := encryptSimple(t, masterKey, cs, input)

			out, err := NewDecrypter(masterKey, encrypted.GetTransformConfig()).Transform(encrypted)
			if err != nil {
				t.Fatalf("decrypt failed: %v", err)
			}

			got, ok := out.(plainSimple)
			if !ok {
				t.Fatalf("decrypt returned %T, want plainSimple", out)
			}
			if !reflect.DeepEqual(got, input) {
				t.Errorf("round trip mismatch:\n got  %+v\n want %+v", got, input)
			}
		})
	}
}

func TestRoundTripNested(t *testing.T) {
	masterKey := hex.EncodeToString([]byte("masterKey"))
	input := plainNested{
		Title: "top",
		Inner: plainSimple{Name: "innerName", Plain: "innerPlain", Count: 5},
		Items: []plainSimple{
			{Name: "a", Plain: "pa", Count: 1},
			{Name: "b", Plain: "pb", Count: 2},
		},
		Numbers: []int{10, 20, 30},
	}

	p, err := NewCryptoParams("AES_256_GCM")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	out, err := NewEncrypter(masterKey, p, input.GetTransformConfig()).Transform(input)
	if err != nil {
		t.Fatalf("encrypt failed: %v", err)
	}
	encrypted := out.(secureNested)

	// The embedded struct and slice elements each get their own CryptoParams.
	if encrypted.Inner.CryptoParams.Nonce == "" {
		t.Error("nested Inner did not receive its own CryptoParams")
	}
	if len(encrypted.Items) != 2 || encrypted.Items[0].CryptoParams.Nonce == "" {
		t.Error("nested slice elements did not receive their own CryptoParams")
	}
	if len(encrypted.Numbers) != 3 {
		t.Fatalf("encrypted Numbers length = %d, want 3", len(encrypted.Numbers))
	}

	back, err := NewDecrypter(masterKey, encrypted.GetTransformConfig()).Transform(encrypted)
	if err != nil {
		t.Fatalf("decrypt failed: %v", err)
	}
	got, ok := back.(plainNested)
	if !ok {
		t.Fatalf("decrypt returned %T, want plainNested", back)
	}
	if !reflect.DeepEqual(got, input) {
		t.Errorf("nested round trip mismatch:\n got  %+v\n want %+v", got, input)
	}
}

func TestDecryptHelperRoundTrip(t *testing.T) {
	// Encrypt and Decrypt are a matched pair: both hex-encode the raw key
	// internally, so a value encrypted with Encrypt decrypts with Decrypt.
	input := plainSimple{Name: "secret", Plain: "public", Count: 99}
	p, err := NewCryptoParams("AES_256_GCM")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	enc, err := Encrypt("masterKey", p, input)
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}

	dec, err := Decrypt("masterKey", enc.(secureSimple))
	if err != nil {
		t.Fatalf("Decrypt failed: %v", err)
	}
	if !reflect.DeepEqual(dec.(plainSimple), input) {
		t.Errorf("helper round trip mismatch:\n got  %+v\n want %+v", dec, input)
	}
}

func TestDecryptWrongKeyFails(t *testing.T) {
	masterKey := hex.EncodeToString([]byte("masterKey"))
	wrongKey := hex.EncodeToString([]byte("wrongKey"))
	input := plainSimple{Name: "secret", Plain: "public", Count: 3}

	encrypted := encryptSimple(t, masterKey, "AES_256_GCM", input)

	if _, err := NewDecrypter(wrongKey, encrypted.GetTransformConfig()).Transform(encrypted); err == nil {
		t.Error("expected decryption with wrong key to fail, got nil error")
	}
}

func TestDecrypterTransformInvalidKey(t *testing.T) {
	masterKey := hex.EncodeToString([]byte("masterKey"))
	encrypted := encryptSimple(t, masterKey, "AES_256_GCM", plainSimple{Name: "n", Plain: "p", Count: 1})

	if _, err := NewDecrypter("nothex!!", encrypted.GetTransformConfig()).Transform(encrypted); err == nil {
		t.Error("expected error for invalid hex master key, got nil")
	}
}

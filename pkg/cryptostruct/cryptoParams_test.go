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

func TestNewCryptoParams(t *testing.T) {
	tests := []struct {
		name        string
		cipherSuite string
		wantErr     bool
	}{
		{name: "AES_256_GCM", cipherSuite: "AES_256_GCM", wantErr: false},
		{name: "CHACHA20_POLY1305", cipherSuite: "CHACHA20_POLY1305", wantErr: false},
		{name: "invalid cipher suite", cipherSuite: "ROT13", wantErr: true},
		{name: "empty cipher suite", cipherSuite: "", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, err := NewCryptoParams(tt.cipherSuite)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("NewCryptoParams(%q) expected error, got nil", tt.cipherSuite)
				}
				return
			}
			if err != nil {
				t.Fatalf("NewCryptoParams(%q) unexpected error: %v", tt.cipherSuite, err)
			}
			if p.CipherSuite != tt.cipherSuite {
				t.Errorf("CipherSuite = %q, want %q", p.CipherSuite, tt.cipherSuite)
			}
			// A fresh 32-byte nonce is hex-encoded into 64 characters.
			if len(p.Nonce) != 64 {
				t.Errorf("Nonce hex length = %d, want 64", len(p.Nonce))
			}
			if _, err := hex.DecodeString(p.Nonce); err != nil {
				t.Errorf("Nonce is not valid hex: %v", err)
			}
		})
	}
}

func TestNewCryptoParamsGeneratesUniqueNonces(t *testing.T) {
	p1, err := NewCryptoParams("AES_256_GCM")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	p2, err := NewCryptoParams("AES_256_GCM")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if p1.Nonce == p2.Nonce {
		t.Errorf("expected unique nonces, both were %q", p1.Nonce)
	}
}

func TestCryptoParamsGetNonce(t *testing.T) {
	t.Run("valid nonce", func(t *testing.T) {
		p := CryptoParams{Nonce: hex.EncodeToString([]byte("0123456789abcdef"))}
		got, err := p.getNonce()
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if string(got) != "0123456789abcdef" {
			t.Errorf("getNonce = %q, want %q", got, "0123456789abcdef")
		}
	})

	t.Run("empty nonce", func(t *testing.T) {
		p := CryptoParams{}
		if _, err := p.getNonce(); err == nil {
			t.Error("expected error for empty nonce, got nil")
		}
	})

	t.Run("invalid hex nonce", func(t *testing.T) {
		p := CryptoParams{Nonce: "not-hex"}
		if _, err := p.getNonce(); err == nil {
			t.Error("expected error for invalid hex nonce, got nil")
		}
	})
}

func TestCryptoParamsGetCipherSuite(t *testing.T) {
	tests := []struct {
		cipherSuite string
		wantErr     bool
	}{
		{"AES_256_GCM", false},
		{"CHACHA20_POLY1305", false},
		{"unknown", true},
	}
	for _, tt := range tests {
		t.Run(tt.cipherSuite, func(t *testing.T) {
			p := CryptoParams{CipherSuite: tt.cipherSuite}
			out, err := p.getCipherSuite()
			if tt.wantErr {
				if err == nil {
					t.Fatal("expected error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(out) != 1 {
				t.Errorf("getCipherSuite returned %d bytes, want 1", len(out))
			}
		})
	}
}

func TestGetCryptoConfig(t *testing.T) {
	masterKey := hex.EncodeToString([]byte("masterKey"))

	t.Run("valid params derive a 32-byte key", func(t *testing.T) {
		p, err := NewCryptoParams("AES_256_GCM")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		cfg, err := p.GetCryptoConfig(masterKey)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(cfg.Key) != 32 {
			t.Errorf("derived key length = %d, want 32", len(cfg.Key))
		}
		if len(cfg.CipherSuites) != 1 {
			t.Errorf("CipherSuites length = %d, want 1", len(cfg.CipherSuites))
		}
	})

	t.Run("same nonce and key derive the same encryption key", func(t *testing.T) {
		p, err := NewCryptoParams("AES_256_GCM")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		a, err := p.GetCryptoConfig(masterKey)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		b, err := p.GetCryptoConfig(masterKey)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if hex.EncodeToString(a.Key) != hex.EncodeToString(b.Key) {
			t.Error("expected deterministic key derivation for identical inputs")
		}
	})

	t.Run("invalid hex master key", func(t *testing.T) {
		p, err := NewCryptoParams("AES_256_GCM")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if _, err := p.GetCryptoConfig("nothex!!"); err == nil {
			t.Error("expected error for invalid hex master key, got nil")
		}
	})

	t.Run("missing nonce", func(t *testing.T) {
		p := CryptoParams{CipherSuite: "AES_256_GCM"}
		if _, err := p.GetCryptoConfig(masterKey); err == nil {
			t.Error("expected error for missing nonce, got nil")
		}
	})

	t.Run("invalid cipher suite", func(t *testing.T) {
		p, err := NewCryptoParams("AES_256_GCM")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		p.CipherSuite = "bogus"
		if _, err := p.GetCryptoConfig(masterKey); err == nil {
			t.Error("expected error for invalid cipher suite, got nil")
		}
	})
}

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

func TestConvertValueToHexString(t *testing.T) {
	t.Run("string", func(t *testing.T) {
		got, err := convertValueToHexString(reflect.ValueOf("hello"))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if want := hex.EncodeToString([]byte("hello")); got != want {
			t.Errorf("convertValueToHexString(\"hello\") = %q, want %q", got, want)
		}
	})

	t.Run("int is fixed 8-byte big-endian", func(t *testing.T) {
		got, err := convertValueToHexString(reflect.ValueOf(1))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if want := "0000000000000001"; got != want {
			t.Errorf("convertValueToHexString(1) = %q, want %q", got, want)
		}
	})
}

func TestConvertHexStringToValue(t *testing.T) {
	t.Run("string round trip", func(t *testing.T) {
		encoded, err := convertValueToHexString(reflect.ValueOf("round trip"))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		got, err := convertHexStringToValue(encoded, reflect.String)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got.Kind() != reflect.String || got.String() != "round trip" {
			t.Errorf("got %v (%s), want \"round trip\"", got, got.Kind())
		}
	})

	t.Run("int round trip", func(t *testing.T) {
		encoded, err := convertValueToHexString(reflect.ValueOf(130586))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		got, err := convertHexStringToValue(encoded, reflect.Int)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got.Kind() != reflect.Int || int(got.Int()) != 130586 {
			t.Errorf("got %v (%s), want 130586", got, got.Kind())
		}
	})

	t.Run("invalid hex", func(t *testing.T) {
		if _, err := convertHexStringToValue("zzzz", reflect.String); err == nil {
			t.Error("expected error for invalid hex, got nil")
		}
	})
}

func TestGetEmbeddedTransformConfig(t *testing.T) {
	got := getEmbeddedTransformConfig(reflect.ValueOf(plainSimple{}))
	want := plainSimple{}.GetTransformConfig()
	if reflect.TypeOf(got.Decrypted) != reflect.TypeOf(want.Decrypted) {
		t.Errorf("Decrypted type = %T, want %T", got.Decrypted, want.Decrypted)
	}
	if reflect.TypeOf(got.Encrypted) != reflect.TypeOf(want.Encrypted) {
		t.Errorf("Encrypted type = %T, want %T", got.Encrypted, want.Encrypted)
	}
}

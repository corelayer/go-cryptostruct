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
	"reflect"
	"testing"
)

// TransformConfig links a plaintext type to its encrypted counterpart. A
// plaintext type and its encrypted type must agree on both sides of the config.
func TestTransformConfigPairsAreConsistent(t *testing.T) {
	plain := plainSimple{}.GetTransformConfig()
	secure := secureSimple{}.GetTransformConfig()

	if reflect.TypeOf(plain.Decrypted) != reflect.TypeOf(secure.Decrypted) {
		t.Errorf("Decrypted types differ: %T vs %T", plain.Decrypted, secure.Decrypted)
	}
	if reflect.TypeOf(plain.Encrypted) != reflect.TypeOf(secure.Encrypted) {
		t.Errorf("Encrypted types differ: %T vs %T", plain.Encrypted, secure.Encrypted)
	}
	if _, ok := plain.Decrypted.(plainSimple); !ok {
		t.Errorf("Decrypted = %T, want plainSimple", plain.Decrypted)
	}
	if _, ok := plain.Encrypted.(secureSimple); !ok {
		t.Errorf("Encrypted = %T, want secureSimple", plain.Encrypted)
	}
}

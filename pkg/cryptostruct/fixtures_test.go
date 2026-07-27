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

// This file holds the paired plaintext/encrypted struct fixtures used across the
// encrypter and decrypter tests. Each plaintext type has a matching encrypted type
// with identical field names; secure scalar fields become strings on the encrypted
// side, and every encrypted type carries a CryptoParams field named "CryptoParams".

// --- simple, single-level pair ------------------------------------------------

type plainSimple struct {
	Name  string `secure:"true"`
	Plain string `secure:"false"`
	Count int    `secure:"true"`
}

func (d plainSimple) GetTransformConfig() TransformConfig {
	return TransformConfig{Decrypted: plainSimple{}, Encrypted: secureSimple{}}
}

type secureSimple struct {
	Name         string `secure:"true"`
	Plain        string `secure:"false"`
	Count        string `secure:"true"`
	CryptoParams CryptoParams
}

func (d secureSimple) GetTransformConfig() TransformConfig {
	return TransformConfig{Decrypted: plainSimple{}, Encrypted: secureSimple{}}
}

func (d secureSimple) GetCryptoParams() CryptoParams {
	return d.CryptoParams
}

// --- nested pair: embedded struct, slice of structs, slice of ints ------------

type plainNested struct {
	Title   string        `secure:"true"`
	Inner   plainSimple   `secure:"true"`
	Items   []plainSimple `secure:"true"`
	Numbers []int         `secure:"true"`
}

func (d plainNested) GetTransformConfig() TransformConfig {
	return TransformConfig{Decrypted: plainNested{}, Encrypted: secureNested{}}
}

type secureNested struct {
	Title        string         `secure:"true"`
	Inner        secureSimple   `secure:"true"`
	Items        []secureSimple `secure:"true"`
	Numbers      []string       `secure:"true"`
	CryptoParams CryptoParams
}

func (d secureNested) GetTransformConfig() TransformConfig {
	return TransformConfig{Decrypted: plainNested{}, Encrypted: secureNested{}}
}

func (d secureNested) GetCryptoParams() CryptoParams {
	return d.CryptoParams
}

// Compile-time assertions that the fixtures satisfy the transformer interfaces.
var (
	_ EncryptTransformer = plainSimple{}
	_ EncryptTransformer = plainNested{}
	_ DecryptTransformer = secureSimple{}
	_ DecryptTransformer = secureNested{}
)

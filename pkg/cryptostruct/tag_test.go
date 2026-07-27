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
	"testing"
)

func TestParseTag(t *testing.T) {
	tests := []struct {
		input string
		want  bool
	}{
		{"true", true},
		{"false", false},
		{"", false},
		{"TRUE", false}, // only the exact string "true" enables
		{"1", false},    // not treated as truthy
		{"yes", false},  // not treated as truthy
		{"anything", false},
	}
	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			if got := parseTag(tt.input); got.Enabled != tt.want {
				t.Errorf("parseTag(%q).Enabled = %v, want %v", tt.input, got.Enabled, tt.want)
			}
		})
	}
}

func TestGetTags(t *testing.T) {
	type sample struct {
		Secure    string `secure:"true"`
		Insecure  string `secure:"false"`
		Untagged  string
		Malformed string `secure:"maybe"`
	}

	tags, err := getTags(sample{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Fields without a secure tag are omitted from the map entirely.
	if _, ok := tags["Untagged"]; ok {
		t.Error("expected untagged field to be absent from the tag map")
	}
	if len(tags) != 3 {
		t.Errorf("expected 3 tagged fields, got %d: %v", len(tags), tags)
	}

	if !tags["Secure"].Enabled {
		t.Error(`expected Secure (secure:"true") to be enabled`)
	}
	if tags["Insecure"].Enabled {
		t.Error(`expected Insecure (secure:"false") to be disabled`)
	}
	if tags["Malformed"].Enabled {
		t.Error(`expected Malformed (secure:"maybe") to default to disabled`)
	}
}

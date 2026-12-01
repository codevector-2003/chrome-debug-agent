// Copyright (c) 2026, WSO2 LLC. (https://www.wso2.com).
//
// WSO2 LLC. licenses this file to you under the Apache License,
// Version 2.0 (the "License"); you may not use this file except
// in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing,
// software distributed under the License is distributed on an
// "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
// KIND, either express or implied.  See the License for the
// specific language governing permissions and limitations
// under the License.

package evidence

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDir(t *testing.T) {
	ctx := context.Background()
	d := Dir{Root: t.TempDir()}
	img := []byte("RIFF\x00\x00\x00\x00WEBPVP8 fake")
	sum, err := d.Put(ctx, Item{SessionID: "s1", ActionID: "a1", Kind: Before, MIME: "image/webp", Data: img})
	if err != nil || sum != hash(img) {
		t.Fatalf("put: %v %s", err, sum)
	}
	got, err := d.Get(ctx, "s1", "a1", Before)
	if err != nil || string(got.Data) != string(img) || got.MIME != "image/webp" || got.SHA256 != sum {
		t.Fatalf("get: %+v %v", got, err)
	}
	if list, _ := d.List(ctx, "s1"); len(list) != 1 || list[0].Data != nil {
		t.Fatalf("list: %+v", list)
	}
	if _, err := d.Get(ctx, "s1", "a1", After); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing: %v", err)
	}
	for _, bad := range []Item{
		{SessionID: "../etc", ActionID: "a", Kind: Before, MIME: "image/webp"},
		{SessionID: "s", ActionID: "a/b", Kind: Before, MIME: "image/webp"},
		{SessionID: "s", ActionID: "a", Kind: "other", MIME: "image/webp"},
		{SessionID: "s", ActionID: "a", Kind: Before, MIME: "text/html"},
	} {
		if _, err := d.Put(ctx, bad); err == nil {
			t.Errorf("put %+v should fail", bad)
		}
	}

	// Sweep deletes files past retention.
	old := filepath.Join(d.Root, "s1", "a1-before.webp")
	past := time.Now().Add(-8 * 24 * time.Hour)
	os.Chtimes(old, past, past)
	d.Put(ctx, Item{SessionID: "s1", ActionID: "a2", Kind: Before, MIME: "image/webp", Data: img})
	if n, _ := d.Sweep(7 * 24 * time.Hour); n != 1 {
		t.Fatalf("sweep deleted %d", n)
	}
	if list, _ := d.List(ctx, "s1"); len(list) != 1 || list[0].ActionID != "a2" {
		t.Fatalf("after sweep: %+v", list)
	}
}

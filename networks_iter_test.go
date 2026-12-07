package peercloak

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

// ListAll pages through every network: it follows next_cursor, stops when has_more is
// false, and then answers nil, nil without another request.
func TestNetworksListAll(t *testing.T) {
	var cursors []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cursors = append(cursors, r.URL.Query().Get("cursor"))
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("cursor") == "" {
			_, _ = io.WriteString(w, `{"data":[{"id":"n1"},{"id":"n2"}],"meta":{"has_more":true,"next_cursor":"c2"}}`)
			return
		}
		_, _ = io.WriteString(w, `{"data":[{"id":"n3"}],"meta":{"has_more":false}}`)
	}))
	t.Cleanup(server.Close)
	client := NewClient(NewStaticToken("t"), WithBaseURL(server.URL))

	var it *NetworkIterator = client.Networks().ListAll(context.Background(), "")
	var got []string
	for {
		n, err := it.Next()
		if err != nil {
			t.Fatal(err)
		}
		if n == nil {
			break
		}
		got = append(got, n.ID)
	}
	if len(got) != 3 || got[0] != "n1" || got[2] != "n3" {
		t.Errorf("networks: %v", got)
	}
	if n, err := it.Next(); n != nil || err != nil {
		t.Errorf("after the end: %v %v", n, err)
	}
	if len(cursors) != 2 || cursors[1] != "c2" {
		t.Errorf("requests with cursors %q", cursors)
	}
}

// An error from a page is returned, not taken for the end.
func TestNetworksListAllError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"title":"Forbidden","status":403}`)
	}))
	t.Cleanup(server.Close)
	it := NewClient(NewStaticToken("t"), WithBaseURL(server.URL)).Networks().ListAll(context.Background(), "")
	if n, err := it.Next(); err == nil || n != nil {
		t.Errorf("Next: %v %v", n, err)
	}
}

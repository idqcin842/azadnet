package botapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDirectGetMe(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/bot123:ABC/") {
			t.Errorf("path=%s", r.URL.Path)
		}
		w.Write([]byte(`{"ok":true,"result":{"id":7,"is_bot":true,"first_name":"AzadBot","username":"azadnet_bot"}}`))
	}))
	defer srv.Close()

	c := &Client{Token: "123:ABC", Transport: Direct(srv.URL, srv.Client())}
	u, err := c.GetMe(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if u.Username != "azadnet_bot" || !u.IsBot {
		t.Fatalf("user=%+v", u)
	}
}

func TestAPIError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"ok":false,"error_code":401,"description":"Unauthorized"}`))
	}))
	defer srv.Close()
	c := &Client{Token: "bad", Transport: Direct(srv.URL, srv.Client())}
	_, err := c.GetMe(context.Background())
	if err == nil || !strings.Contains(err.Error(), "Unauthorized") {
		t.Fatalf("err=%v", err)
	}
}

func TestRelayTransportShape(t *testing.T) {
	// The relay transport simply receives (token, method, params).
	var gotMethod, gotToken string
	relay := func(ctx context.Context, token, method string, params map[string]any) (json.RawMessage, error) {
		gotToken, gotMethod = token, method
		return json.RawMessage(`[{"update_id":1}]`), nil
	}
	c := &Client{Token: "T", Transport: relay}
	ups, err := c.GetUpdates(context.Background(), 0, 0)
	if err != nil || len(ups) != 1 {
		t.Fatalf("ups=%v err=%v", ups, err)
	}
	if gotMethod != "getUpdates" || gotToken != "T" {
		t.Fatalf("method=%s token=%s", gotMethod, gotToken)
	}
}

func TestSendMessageParams(t *testing.T) {
	relay := func(ctx context.Context, token, method string, params map[string]any) (json.RawMessage, error) {
		if method != "sendMessage" {
			t.Errorf("method=%s", method)
		}
		if params["chat_id"] != int64(42) {
			t.Errorf("chat_id=%v", params["chat_id"])
		}
		if params["text"] != "hi" {
			t.Errorf("text=%v", params["text"])
		}
		return json.RawMessage(`{"message_id":1}`), nil
	}
	c := &Client{Token: "T", Transport: relay}
	if err := c.SendMessage(context.Background(), 42, "hi"); err != nil {
		t.Fatal(err)
	}
}

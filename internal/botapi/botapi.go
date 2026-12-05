// Package botapi is a minimal Telegram Bot API client. It can call the API
// directly, or through the AzadNet worker relay when Telegram is blocked.
package botapi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

// Transport performs one Bot API call. Direct mode posts to api.telegram.org;
// relay mode forwards the call through the deployed worker.
type Transport func(ctx context.Context, token, method string, params map[string]any) (json.RawMessage, error)

// Client wraps a bot token and a transport.
type Client struct {
	Token     string
	Transport Transport
	HTTP      *http.Client
}

// Direct returns a Transport that calls the Bot API over plain HTTPS.
func Direct(baseURL string, hc *http.Client) Transport {
	if baseURL == "" {
		baseURL = "https://api.telegram.org"
	}
	if hc == nil {
		hc = &http.Client{Timeout: 45 * time.Second}
	}
	return func(ctx context.Context, token, method string, params map[string]any) (json.RawMessage, error) {
		body, err := json.Marshal(params)
		if err != nil {
			return nil, err
		}
		url := fmt.Sprintf("%s/bot%s/%s", baseURL, token, method)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := hc.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		return decodeResult(resp.Body)
	}
}

type apiResponse struct {
	OK          bool            `json:"ok"`
	Result      json.RawMessage `json:"result"`
	Description string          `json:"description"`
	ErrorCode   int             `json:"error_code"`
}

func decodeResult(r io.Reader) (json.RawMessage, error) {
	raw, err := io.ReadAll(io.LimitReader(r, 8<<20))
	if err != nil {
		return nil, err
	}
	var ar apiResponse
	if err := json.Unmarshal(raw, &ar); err != nil {
		return nil, fmt.Errorf("botapi: bad response: %w", err)
	}
	if !ar.OK {
		return nil, fmt.Errorf("botapi: %d %s", ar.ErrorCode, ar.Description)
	}
	return ar.Result, nil
}

// Do performs a Bot API call.
func (c *Client) Do(ctx context.Context, method string, params map[string]any) (json.RawMessage, error) {
	if params == nil {
		params = map[string]any{}
	}
	return c.Transport(ctx, c.Token, method, params)
}

// User is a Telegram user subset.
type User struct {
	ID        int64  `json:"id"`
	IsBot     bool   `json:"is_bot"`
	FirstName string `json:"first_name"`
	Username  string `json:"username"`
}

// GetMe validates the bot token and returns the bot identity.
func (c *Client) GetMe(ctx context.Context) (*User, error) {
	raw, err := c.Do(ctx, "getMe", nil)
	if err != nil {
		return nil, err
	}
	var u User
	if err := json.Unmarshal(raw, &u); err != nil {
		return nil, err
	}
	return &u, nil
}

// Update mirrors the Update type (only the fields we need).
type Update struct {
	UpdateID int64 `json:"update_id"`
	Message  *struct {
		Chat struct {
			ID   int64  `json:"id"`
			Type string `json:"type"`
		} `json:"chat"`
		Text string `json:"text"`
	} `json:"message"`
}

// GetUpdates fetches pending updates (long poll).
func (c *Client) GetUpdates(ctx context.Context, offset int64, timeout int) ([]Update, error) {
	raw, err := c.Do(ctx, "getUpdates", map[string]any{
		"offset":          offset,
		"timeout":         timeout,
		"allowed_updates": []string{"message"},
	})
	if err != nil {
		return nil, err
	}
	var ups []Update
	if err := json.Unmarshal(raw, &ups); err != nil {
		return nil, err
	}
	return ups, nil
}

// SendMessage sends a text message.
func (c *Client) SendMessage(ctx context.Context, chatID int64, text string) error {
	_, err := c.Do(ctx, "sendMessage", map[string]any{
		"chat_id": chatID,
		"text":    text,
	})
	return err
}

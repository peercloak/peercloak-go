package peercloak

import (
	"context"
	"fmt"
)

// Webhooks returns a WebhooksService for managing webhooks.
func (c *Client) Webhooks() *WebhooksService {
	return &WebhooksService{client: c}
}

// WebhooksService provides operations on webhooks.
type WebhooksService struct {
	client *Client
}

// Create registers a new webhook endpoint.
func (s *WebhooksService) Create(ctx context.Context, req *CreateWebhookRequest) (*Webhook, error) {
	var resp struct {
		Data Webhook `json:"data"`
	}
	if err := s.client.do(ctx, "POST", "/api/v1/webhooks", nil, req, &resp); err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// Get retrieves a webhook by ID.
func (s *WebhooksService) Get(ctx context.Context, webhookID string) (*Webhook, error) {
	var resp struct {
		Data Webhook `json:"data"`
	}
	path := fmt.Sprintf("/api/v1/webhooks/%s", seg(webhookID))
	if err := s.client.do(ctx, "GET", path, nil, nil, &resp); err != nil {
		return nil, err
	}
	return &resp.Data, nil
}

// List returns all webhooks for the organization.
func (s *WebhooksService) List(ctx context.Context) ([]*Webhook, error) {
	var resp struct {
		Data []Webhook  `json:"data"`
		Meta CursorMeta `json:"meta"`
	}
	if err := s.client.do(ctx, "GET", "/api/v1/webhooks", nil, nil, &resp); err != nil {
		return nil, err
	}

	webhooks := make([]*Webhook, len(resp.Data))
	for i := range resp.Data {
		webhooks[i] = &resp.Data[i]
	}
	return webhooks, nil
}

// Delete removes a webhook.
func (s *WebhooksService) Delete(ctx context.Context, webhookID string) error {
	path := fmt.Sprintf("/api/v1/webhooks/%s", seg(webhookID))
	return s.client.do(ctx, "DELETE", path, nil, nil, nil)
}

// Package graph ingests abuse mail from a Microsoft 365 mailbox using Microsoft
// Graph with app-only (certificate) authentication. It fetches raw MIME,
// feeds it through the shared pipeline, then moves processed messages out of
// the inbox so they are not handled twice.
package graph

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/The-IT-Dept/abuse-desk/internal/pipeline"
)

const (
	graphBase       = "https://graph.microsoft.com/v1.0"
	processedFolder = "abuse-desk Processed"
	graphScope      = "https://graph.microsoft.com/.default"
)

// Client reads a single mailbox over Microsoft Graph.
type Client struct {
	mailbox  string
	base     string // Graph base URL (overridable in tests)
	getToken func(context.Context) (string, error)
	http     *http.Client
	folderID string // cached id of the processed folder
}

// New builds a Graph client for mailbox, authenticating as the given app with
// the certificate (cert + private key) in pemPath.
func New(tenantID, clientID, mailbox, pemPath string) (*Client, error) {
	pemData, err := os.ReadFile(pemPath)
	if err != nil {
		return nil, fmt.Errorf("read ingest cert: %w", err)
	}
	certs, key, err := azidentity.ParseCertificates(pemData, nil)
	if err != nil {
		return nil, fmt.Errorf("parse ingest cert: %w", err)
	}
	cred, err := azidentity.NewClientCertificateCredential(tenantID, clientID, certs, key, nil)
	if err != nil {
		return nil, fmt.Errorf("client certificate credential: %w", err)
	}
	return &Client{
		mailbox: mailbox,
		base:    graphBase,
		getToken: func(ctx context.Context) (string, error) {
			tk, err := cred.GetToken(ctx, policy.TokenRequestOptions{Scopes: []string{graphScope}})
			if err != nil {
				return "", err
			}
			return tk.Token, nil
		},
		http: &http.Client{Timeout: 60 * time.Second},
	}, nil
}

func (c *Client) do(ctx context.Context, method, u string, body io.Reader, ctype string) (*http.Response, error) {
	tok, err := c.getToken(ctx)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, method, u, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	return c.http.Do(req)
}

// VerifyAccess confirms the credential can read the mailbox, returning the
// resolved mailbox display name. Useful as a startup/health check.
func (c *Client) VerifyAccess(ctx context.Context) (string, error) {
	u := fmt.Sprintf("%s/users/%s?$select=displayName,mail", c.base, url.PathEscape(c.mailbox))
	resp, err := c.do(ctx, http.MethodGet, u, nil, "")
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("graph %d: %s", resp.StatusCode, string(data))
	}
	var out struct {
		DisplayName string `json:"displayName"`
		Mail        string `json:"mail"`
	}
	_ = json.Unmarshal(data, &out)
	return out.DisplayName, nil
}

type graphMessage struct {
	ID                string `json:"id"`
	Subject           string `json:"subject"`
	InternetMessageID string `json:"internetMessageId"`
	ReceivedDateTime  string `json:"receivedDateTime"`
	From              struct {
		EmailAddress struct {
			Address string `json:"address"`
		} `json:"emailAddress"`
	} `json:"from"`
}

// PollOnce fetches up to max inbox messages, processes each through proc, and
// moves them to the processed folder. It returns how many were processed.
func (c *Client) PollOnce(ctx context.Context, proc *pipeline.Processor, max int) (int, error) {
	if max <= 0 {
		max = 25
	}
	if err := c.ensureFolder(ctx); err != nil {
		return 0, err
	}
	listURL := fmt.Sprintf("%s/users/%s/mailFolders/inbox/messages?$top=%d&$select=id,subject,internetMessageId,receivedDateTime,from",
		c.base, url.PathEscape(c.mailbox), max)
	resp, err := c.do(ctx, http.MethodGet, listURL, nil, "")
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("graph list %d: %s", resp.StatusCode, string(data))
	}
	var list struct {
		Value []graphMessage `json:"value"`
	}
	if err := json.Unmarshal(data, &list); err != nil {
		return 0, err
	}

	var processed int
	for _, m := range list.Value {
		raw, err := c.fetchRaw(ctx, m.ID)
		if err != nil {
			return processed, err
		}
		received, _ := time.Parse(time.RFC3339, m.ReceivedDateTime)
		_, perr := proc.Process(ctx, raw, pipeline.Meta{
			Mailbox:    c.mailbox,
			MessageID:  m.InternetMessageID,
			From:       m.From.EmailAddress.Address,
			Subject:    m.Subject,
			ReceivedAt: received,
		})
		if perr != nil {
			// Leave the message in the inbox for retry/inspection.
			continue
		}
		if err := c.move(ctx, m.ID, c.folderID); err != nil {
			return processed, err
		}
		processed++
	}
	return processed, nil
}

func (c *Client) fetchRaw(ctx context.Context, id string) ([]byte, error) {
	u := fmt.Sprintf("%s/users/%s/messages/%s/$value", c.base, url.PathEscape(c.mailbox), url.PathEscape(id))
	resp, err := c.do(ctx, http.MethodGet, u, nil, "")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("graph $value %d: %s", resp.StatusCode, string(raw))
	}
	return raw, nil
}

func (c *Client) move(ctx context.Context, id, destID string) error {
	u := fmt.Sprintf("%s/users/%s/messages/%s/move", c.base, url.PathEscape(c.mailbox), url.PathEscape(id))
	body, _ := json.Marshal(map[string]string{"destinationId": destID})
	resp, err := c.do(ctx, http.MethodPost, u, bytes.NewReader(body), "application/json")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		return fmt.Errorf("graph move %d", resp.StatusCode)
	}
	return nil
}

// ensureFolder finds or creates the processed folder and caches its id.
func (c *Client) ensureFolder(ctx context.Context) error {
	if c.folderID != "" {
		return nil
	}
	q := fmt.Sprintf("%s/users/%s/mailFolders?$filter=%s",
		c.base, url.PathEscape(c.mailbox), url.QueryEscape(fmt.Sprintf("displayName eq '%s'", processedFolder)))
	resp, err := c.do(ctx, http.MethodGet, q, nil, "")
	if err != nil {
		return err
	}
	data, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		var found struct {
			Value []struct {
				ID string `json:"id"`
			} `json:"value"`
		}
		if json.Unmarshal(data, &found) == nil && len(found.Value) > 0 {
			c.folderID = found.Value[0].ID
			return nil
		}
	}
	// Create it.
	body, _ := json.Marshal(map[string]any{"displayName": processedFolder})
	cr, err := c.do(ctx, http.MethodPost, fmt.Sprintf("%s/users/%s/mailFolders", c.base, url.PathEscape(c.mailbox)),
		bytes.NewReader(body), "application/json")
	if err != nil {
		return err
	}
	cdata, _ := io.ReadAll(cr.Body)
	cr.Body.Close()
	if cr.StatusCode != http.StatusCreated {
		return fmt.Errorf("create folder %d: %s", cr.StatusCode, string(cdata))
	}
	var created struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(cdata, &created); err != nil {
		return err
	}
	c.folderID = created.ID
	return nil
}

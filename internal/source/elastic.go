package source

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
)

// ElasticConfig describes a read-only scan of Elasticsearch / OpenSearch.
type ElasticConfig struct {
	URL      string // e.g. https://es.internal:9200
	Index    string // index or pattern, e.g. "logs-*"
	User     string
	Password string
	APIKey   string // Elasticsearch API key (base64 id:key)
	Since    string // e.g. "7d" → only docs with @timestamp >= now-7d
	Limit    int64  // max documents (0 = 100k)
	PageSize int    // scroll page size (default 500)
	Insecure bool   // skip TLS verification
}

var (
	sinceRe = regexp.MustCompile(`^\d+[smhdwMy]$`)
	indexRe = regexp.MustCompile(`^[A-Za-z0-9._*,\-:+]+$`)
)

// ScanElastic reads documents with the scroll API (read-only) and calls fn
// for each with the index it came from.
func ScanElastic(ctx context.Context, cfg ElasticConfig, fn func(index string, doc map[string]any)) error {
	if cfg.Limit <= 0 {
		cfg.Limit = 100_000
	}
	if cfg.PageSize <= 0 {
		cfg.PageSize = 500
	}
	if int64(cfg.PageSize) > cfg.Limit {
		cfg.PageSize = int(cfg.Limit)
	}
	base := strings.TrimRight(cfg.URL, "/")
	client := &http.Client{Timeout: 60 * time.Second}
	if cfg.Insecure {
		client.Transport = &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}} //nolint:gosec // opt-in flag
	}

	if !indexRe.MatchString(cfg.Index) {
		return fmt.Errorf("invalid index pattern %q", cfg.Index)
	}
	query := map[string]any{"match_all": map[string]any{}}
	if cfg.Since != "" {
		if !sinceRe.MatchString(cfg.Since) {
			return fmt.Errorf("--since must look like 24h or 7d, got %q", cfg.Since)
		}
		query = map[string]any{"range": map[string]any{"@timestamp": map[string]any{"gte": "now-" + cfg.Since}}}
	}
	body, _ := json.Marshal(map[string]any{"size": cfg.PageSize, "query": query, "sort": []string{"_doc"}})

	var resp scrollResp
	if err := esDo(ctx, client, cfg, http.MethodPost, base+"/"+cfg.Index+"/_search?scroll=2m", body, &resp); err != nil {
		return err
	}
	scrollID := resp.ScrollID
	defer func() {
		if scrollID != "" {
			b, _ := json.Marshal(map[string]any{"scroll_id": scrollID})
			_ = esDo(context.Background(), client, cfg, http.MethodDelete, base+"/_search/scroll", b, nil)
		}
	}()

	var seen int64
	for {
		if len(resp.Hits.Hits) == 0 {
			return nil
		}
		for _, h := range resp.Hits.Hits {
			fn(h.Index, h.Source)
			seen++
			if seen >= cfg.Limit {
				return nil
			}
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		b, _ := json.Marshal(map[string]any{"scroll": "2m", "scroll_id": scrollID})
		resp = scrollResp{}
		if err := esDo(ctx, client, cfg, http.MethodPost, base+"/_search/scroll", b, &resp); err != nil {
			return err
		}
		if resp.ScrollID != "" {
			scrollID = resp.ScrollID
		}
	}
}

type scrollResp struct {
	ScrollID string `json:"_scroll_id"`
	Hits     struct {
		Hits []struct {
			Index  string         `json:"_index"`
			Source map[string]any `json:"_source"`
		} `json:"hits"`
	} `json:"hits"`
}

func esDo(ctx context.Context, client *http.Client, cfg ElasticConfig, method, u string, body []byte, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, u, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	switch {
	case cfg.APIKey != "":
		req.Header.Set("Authorization", "ApiKey "+cfg.APIKey)
	case cfg.User != "":
		req.SetBasicAuth(cfg.User, cfg.Password)
	}
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(res.Body, 2048))
		return fmt.Errorf("elasticsearch %s %s: %s: %s", method, u, res.Status, strings.TrimSpace(string(msg)))
	}
	if out == nil {
		return nil
	}
	dec := json.NewDecoder(res.Body)
	dec.UseNumber()
	return dec.Decode(out)
}

var indexDate = regexp.MustCompile(`([-_.]\d{4}[-_.]\d{2}([-_.]\d{2})?|[-_.]\d{6,8}|-\d{6})$`)

// ServiceFromIndex guesses a service from an index name: "logs-payments-api-2026.12.18" → "logs-payments-api".
func ServiceFromIndex(index string) string {
	s := strings.TrimPrefix(index, ".ds-")
	s = regexp.MustCompile(`-\d{6}$`).ReplaceAllString(s, "") // data-stream generation suffix
	s = indexDate.ReplaceAllString(s, "")
	if s == "" {
		return index
	}
	return s
}

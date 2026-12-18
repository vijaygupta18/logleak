package source

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// LokiConfig describes a read-only scan of Grafana Loki.
type LokiConfig struct {
	URL      string // e.g. http://loki:3100
	Query    string // LogQL stream selector, default {job=~".+"}
	Since    time.Duration
	Limit    int64 // max lines (default 100k)
	PageSize int64 // lines per request (default 5000)
	User     string
	Password string
	Token    string // bearer token (Grafana Cloud)
	OrgID    string // X-Scope-OrgID for multi-tenant Loki
}

// ScanLoki pages backwards through query_range and calls fn per log line.
func ScanLoki(ctx context.Context, c LokiConfig, fn func(service string, labels map[string]string, ts time.Time, line string)) error {
	if c.Query == "" {
		c.Query = `{job=~".+"}`
	}
	if c.Limit <= 0 {
		c.Limit = 100_000
	}
	if c.Since <= 0 {
		c.Since = 24 * time.Hour
	}
	client := &http.Client{Timeout: 60 * time.Second}
	base := strings.TrimRight(c.URL, "/") + "/loki/api/v1/query_range"
	end := time.Now()
	start := end.Add(-c.Since)
	if c.PageSize <= 0 {
		c.PageSize = 5000
	}
	var seen int64
	for seen < c.Limit {
		page := c.PageSize
		if left := c.Limit - seen; left < page {
			page = left
		}
		q := url.Values{}
		q.Set("query", c.Query)
		q.Set("start", strconv.FormatInt(start.UnixNano(), 10))
		q.Set("end", strconv.FormatInt(end.UnixNano(), 10))
		q.Set("limit", strconv.FormatInt(page, 10))
		q.Set("direction", "backward")
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"?"+q.Encode(), nil)
		if err != nil {
			return err
		}
		switch {
		case c.Token != "":
			req.Header.Set("Authorization", "Bearer "+c.Token)
		case c.User != "":
			req.SetBasicAuth(c.User, c.Password)
		}
		if c.OrgID != "" {
			req.Header.Set("X-Scope-OrgID", c.OrgID)
		}
		res, err := client.Do(req)
		if err != nil {
			return err
		}
		var body lokiResp
		if res.StatusCode >= 300 {
			msg, _ := io.ReadAll(io.LimitReader(res.Body, 2048))
			res.Body.Close()
			return fmt.Errorf("loki: %s: %s", res.Status, strings.TrimSpace(string(msg)))
		}
		err = json.NewDecoder(res.Body).Decode(&body)
		res.Body.Close()
		if err != nil {
			return fmt.Errorf("loki: %w", err)
		}
		type entry struct {
			ts     int64
			line   string
			labels map[string]string
		}
		var entries []entry
		for _, st := range body.Data.Result {
			for _, v := range st.Values {
				ns, err := strconv.ParseInt(v[0], 10, 64)
				if err != nil {
					continue
				}
				entries = append(entries, entry{ns, v[1], st.Stream})
			}
		}
		if len(entries) == 0 {
			return nil
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].ts > entries[j].ts })
		for _, e := range entries {
			fn(ServiceFromLabels(e.labels), e.labels, time.Unix(0, e.ts).UTC(), e.line)
			if seen++; seen >= c.Limit {
				return nil
			}
		}
		oldest := entries[len(entries)-1].ts
		if int64(len(entries)) < page || oldest <= start.UnixNano() {
			return nil
		}
		end = time.Unix(0, oldest-1)
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	return nil
}

type lokiResp struct {
	Data struct {
		Result []struct {
			Stream map[string]string `json:"stream"`
			Values [][2]string       `json:"values"`
		} `json:"result"`
	} `json:"data"`
}

// ServiceFromLabels picks the most specific service-like label.
func ServiceFromLabels(l map[string]string) string {
	for _, k := range []string{"service_name", "service", "app", "app_kubernetes_io_name", "container", "job"} {
		if v := l[k]; v != "" {
			return v
		}
	}
	return "loki"
}

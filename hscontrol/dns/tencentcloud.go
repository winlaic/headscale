package dns

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/libdns/libdns"
	"github.com/libdns/tencentcloud"
)

// tencentDNS adapts Tencent Cloud DNSPod to Headscale's TXT-only interface.
// v1.4.3 of libdns/tencentcloud has no JSON tags and ignores HTTP status and
// Response.Error. Reuse its signing and wire types, but check every response
// locally, without replacing http.DefaultClient for the rest of Headscale.
type tencentDNS struct {
	SecretID     string `json:"secret_id"`
	SecretKey    string `json:"secret_key"`
	SessionToken string `json:"session_token,omitempty"`

	client *http.Client
}

var _ Provider = (*tencentDNS)(nil)

// Keep the created ID: DescribeRecordList can lag creation by 30 seconds.
// Bind it to the complete record, so changing the value or zone cannot
// accidentally delete the original challenge through stale ProviderData.
type tencentRecordID struct {
	id                uint64
	zone, name, value string
}

var tencentHTTPClient = &http.Client{
	Timeout: 30 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

func (*tencentDNS) record(zone string, record libdns.Record) (string, libdns.RR, error) {
	domain := strings.TrimSuffix(zone, ".")
	rr := record.RR()
	// Reject empty values instead of interpreting them as deletion of a
	// whole RRset. All callers publish a non-empty ACME challenge value.
	if domain == "" || rr.Type != "TXT" || rr.Data == "" || strings.HasSuffix(rr.Name, ".") {
		return "", libdns.RR{}, errors.New("tencentcloud: expected a zone and non-empty relative TXT record")
	}

	if rr.Name == "" {
		rr.Name = "@"
	}

	return domain, rr, nil
}

func (p *tencentDNS) AppendRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	var out []libdns.Record

	for _, record := range records {
		domain, rr, err := p.record(zone, record)
		if err != nil {
			return out, err
		}

		// The free DNSPod plan has a 600-second minimum TTL.
		ttl := max(rr.TTL, 10*time.Minute)

		response, err := p.request(ctx, tencentcloud.CreateRecord, tencentcloud.CreateModifyRecordRequest{
			Domain: domain, SubDomain: rr.Name, RecordType: "TXT", RecordLine: "默认", Value: rr.Data,
			TTL: int64(ttl.Seconds()),
		})
		if err != nil {
			return out, err
		}

		if response.RecordId == 0 {
			return out, errors.New("tencentcloud CreateRecord: missing record ID")
		}

		out = append(out, libdns.TXT{
			Name: rr.Name, TTL: ttl, Text: rr.Data,
			ProviderData: tencentRecordID{id: response.RecordId, zone: domain, name: rr.Name, value: rr.Data},
		})
	}

	return out, nil
}

func (p *tencentDNS) DeleteRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	var out []libdns.Record

	for _, record := range records {
		domain, rr, err := p.record(zone, record)
		if err != nil {
			return out, err
		}

		var id uint64
		if txt, ok := record.(libdns.TXT); ok {
			if data, ok := txt.ProviderData.(tencentRecordID); ok &&
				data.zone == domain && data.name == rr.Name && data.value == rr.Data {
				id = data.id
			}
		}

		if id == 0 {
			id, err = p.findRecord(ctx, domain, rr)
			if err != nil {
				return out, err
			}
		}

		if id == 0 {
			continue
		}

		_, err = p.request(ctx, tencentcloud.DeleteRecord, tencentcloud.DeleteRecordRequest{Domain: domain, RecordId: id})
		if err != nil {
			return out, err
		}

		out = append(out, record)
	}

	return out, nil
}

func (p *tencentDNS) findRecord(ctx context.Context, domain string, rr libdns.RR) (uint64, error) {
	const pageSize = 100

	for offset := 0; ; offset += pageSize {
		response, err := p.request(ctx, tencentcloud.DescribeRecordList, struct {
			Domain       string
			SubDomain    string
			RecordType   string
			RecordLine   string
			ErrorOnEmpty string
			Limit        int
			Offset       int
		}{domain, rr.Name, "TXT", "默认", "no", pageSize, offset})
		if err != nil {
			return 0, err
		}

		for _, item := range response.RecordList {
			if item.RecordId > 0 && item.Name == rr.Name && item.Type == "TXT" && item.Value == rr.Data {
				return uint64(item.RecordId), nil
			}
		}

		if len(response.RecordList) < pageSize {
			return 0, nil
		}
	}
}

func (p *tencentDNS) request(ctx context.Context, action string, input any) (*tencentcloud.ResponseData, error) {
	data, err := json.Marshal(input)
	if err != nil {
		return nil, fmt.Errorf("tencentcloud %s: cannot encode request", action)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://dnspod.tencentcloudapi.com", bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("tencentcloud %s: cannot create request", action)
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-TC-Version", "2021-03-23")
	tencentcloud.SignRequest(p.SecretID, p.SecretKey, p.SessionToken, req, action, string(data))

	client := p.client
	if client == nil {
		client = tencentHTTPClient
	}

	resp, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("tencentcloud %s: %w", action, ctx.Err())
		}

		// Transport errors and API messages can echo headers or request
		// values. Never include them in logs returned to callers.
		return nil, fmt.Errorf("tencentcloud %s: HTTP request failed", action)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("tencentcloud %s: HTTP status %d", action, resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, fmt.Errorf("tencentcloud %s: cannot read response", action)
	}

	var envelope struct {
		Response *tencentcloud.ResponseData
	}

	if json.Unmarshal(body, &envelope) != nil || envelope.Response == nil {
		return nil, fmt.Errorf("tencentcloud %s: invalid response", action)
	}

	if envelope.Response.Error != nil {
		return nil, fmt.Errorf("tencentcloud %s: API request failed", action)
	}

	return envelope.Response, nil
}

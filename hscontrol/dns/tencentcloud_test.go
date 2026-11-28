package dns

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/libdns/libdns"
	"github.com/libdns/tencentcloud"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type tencentTransport func(*http.Request) (*http.Response, error)

func (f tencentTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

// All requests terminate in this in-memory transport. No credentials or
// network access are needed, even when the request URL is the real endpoint.
func mockTencent(t *testing.T, handle func(string, map[string]any) (int, string)) *tencentDNS {
	t.Helper()

	return &tencentDNS{
		SecretID: "marker-id", SecretKey: "marker-key", SessionToken: "marker-session",
		client: &http.Client{Transport: tencentTransport(func(req *http.Request) (*http.Response, error) {
			assert.Equal(t, "https://dnspod.tencentcloudapi.com", req.URL.String())
			assert.Equal(t, http.MethodPost, req.Method)
			assert.Equal(t, "application/json", req.Header.Get("Content-Type"))
			assert.Equal(t, "2021-03-23", req.Header.Get("X-TC-Version"))
			assert.Equal(t, "marker-session", req.Header.Get("X-TC-Token"))
			assert.Contains(t, req.Header.Get("Authorization"), "TC3-HMAC-SHA256 Credential=marker-id/")
			assert.NotContains(t, req.Header.Get("Authorization"), "marker-key")

			var input map[string]any
			require.NoError(t, json.NewDecoder(req.Body).Decode(&input))

			status, body := handle(req.Header.Get("X-TC-Action"), input)

			return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
		})},
	}
}

func TestTencentConfiguration(t *testing.T) {
	assert.Contains(t, ProviderNames(), "tencentcloud")
	assert.Equal(t, []string{"secret_id", "secret_key", "session_token"}, SettingNames("tencentcloud"))

	path := filepath.Join(t.TempDir(), "key")
	require.NoError(t, os.WriteFile(path, []byte("marker-key\n"), 0o600))

	p, err := NewProvider("TencentCloud", map[string]any{"secret_id": "marker-id", "secret_key": "file:" + path},
		func(k string) (any, bool) { return "marker-session", k == "session_token" }, readSecret)
	require.NoError(t, err)
	assert.Equal(t, &tencentDNS{SecretID: "marker-id", SecretKey: "marker-key", SessionToken: "marker-session"}, p)

	for _, settings := range []map[string]any{
		{}, {"secret_id": "marker-id"}, {"secret_key": "marker-key"},
		{"secret_id": "marker-id", "secret_key": "marker-key", "secret_key_path": path},
		{"secret_id": "marker-id", "secret_key": map[string]any{"marker-key": "marker-value"}},
		{"secret_id": "marker-id", "secret_key": "marker-key", "session_token": []any{"marker-session"}},
	} {
		_, err := NewProvider("tencentcloud", settings, noEnv, readSecret)
		require.ErrorIs(t, err, ErrProviderConfig)
		assert.NotContains(t, err.Error(), "marker-")
	}

	_, err = NewProvider("tencentcloud", map[string]any{"secret_id": "file:/missing-id", "secret_key": "file:/missing-key"},
		noEnv, unreadSecret)
	require.NoError(t, err, "configuration checks can leave secret files unread")
}

func TestTencentChallengeLifecycle(t *testing.T) {
	var actions []string

	p := mockTencent(t, func(action string, input map[string]any) (int, string) {
		actions = append(actions, action)
		assert.Equal(t, "example.com", input["Domain"])

		switch action {
		case tencentcloud.CreateRecord:
			assert.Equal(t, "_acme-challenge.node.ts", input["SubDomain"])
			assert.Equal(t, "TXT", input["RecordType"])
			assert.Equal(t, "默认", input["RecordLine"])
			assert.Equal(t, "challenge", input["Value"])
			assert.Equal(t, float64(600), input["TTL"], "support DNSPod's free plan")

			return http.StatusOK, `{"Response":{"RecordId":42}}`
		case tencentcloud.DeleteRecord:
			assert.Equal(t, float64(42), input["RecordId"])

			return http.StatusOK, `{"Response":{"RequestId":"deleted"}}`
		default:
			t.Fatalf("unexpected action %s: cleanup must use the created ID without an eventually consistent lookup", action)

			return 0, ""
		}
	})

	records := []libdns.Record{libdns.TXT{Name: "_acme-challenge.node.ts", Text: "challenge", TTL: time.Minute}}
	created, err := p.AppendRecords(t.Context(), "example.com.", records)
	require.NoError(t, err)
	require.Len(t, created, 1)

	deleted, err := p.DeleteRecords(t.Context(), "example.com", created)
	require.NoError(t, err)
	assert.Equal(t, created, deleted)
	assert.Equal(t, []string{"CreateRecord", "DeleteRecord"}, actions)
}

func TestTencentDeletesOnlyMatchingTXT(t *testing.T) {
	for _, zone := range []string{"example.com", "example.com."} {
		t.Run(zone, func(t *testing.T) {
			var deleted []float64

			p := mockTencent(t, func(action string, input map[string]any) (int, string) {
				assert.Equal(t, "example.com", input["Domain"])

				if action == tencentcloud.DescribeRecordList {
					assert.Equal(t, "_acme-challenge.node.ts", input["SubDomain"])
					assert.Equal(t, "no", input["ErrorOnEmpty"])

					return http.StatusOK, `{"Response":{"RecordList":[
						{"RecordId":1,"Name":"_acme-challenge.node.ts","Type":"TXT","Value":"other-order"},
						{"RecordId":2,"Name":"_acme-challenge.other.ts","Type":"TXT","Value":"challenge"},
						{"RecordId":3,"Name":"_acme-challenge.node.ts","Type":"CNAME","Value":"challenge"},
						{"RecordId":4,"Name":"_acme-challenge.node.ts","Type":"TXT","Value":"challenge"}
					]}}`
				}

				require.Equal(t, tencentcloud.DeleteRecord, action)
				deleted = append(deleted, input["RecordId"].(float64))

				return http.StatusOK, `{"Response":{"RequestId":"deleted"}}`
			})

			got, err := p.DeleteRecords(t.Context(), zone, acmeTXT("node.ts", "challenge"))
			require.NoError(t, err)
			assert.Len(t, got, 1)
			assert.Equal(t, []float64{4}, deleted)
		})
	}
}

func TestTencentLookupPaginationAndAbsent(t *testing.T) {
	for _, found := range []bool{false, true} {
		t.Run(map[bool]string{false: "absent", true: "second page"}[found], func(t *testing.T) {
			var offsets []float64
			var deleted bool

			p := mockTencent(t, func(action string, input map[string]any) (int, string) {
				if action == tencentcloud.DeleteRecord {
					deleted = true
					assert.Equal(t, float64(101), input["RecordId"])

					return http.StatusOK, `{"Response":{}}`
				}

				offsets = append(offsets, input["Offset"].(float64))
				if input["Offset"] == float64(0) {
					items := make([]tencentcloud.RecordInfo, 100)
					for i := range items {
						items[i] = tencentcloud.RecordInfo{RecordId: int64(i + 1), Name: "_acme-challenge.node", Type: "TXT", Value: "other"}
					}

					body, err := json.Marshal(tencentcloud.Response{Response: tencentcloud.ResponseData{RecordList: items}})
					require.NoError(t, err)

					return http.StatusOK, string(body)
				}

				if found {
					return http.StatusOK, `{"Response":{"RecordList":[{"RecordId":101,"Name":"_acme-challenge.node","Type":"TXT","Value":"challenge"}]}}`
				}

				return http.StatusOK, `{"Response":{"RecordList":[]}}`
			})

			got, err := p.DeleteRecords(t.Context(), "example.com", acmeTXT("node", "challenge"))
			require.NoError(t, err)
			assert.Equal(t, []float64{0, 100}, offsets)
			assert.Equal(t, found, deleted)
			assert.Len(t, got, map[bool]int{false: 0, true: 1}[found])
		})
	}
}

func TestTencentRejectsUnsafeRecords(t *testing.T) {
	p := mockTencent(t, func(string, map[string]any) (int, string) {
		t.Fatal("invalid records must not make any request")

		return 0, ""
	})

	for _, record := range []libdns.Record{
		libdns.TXT{Name: "_acme-challenge.node", Text: ""},
		libdns.TXT{Name: "_acme-challenge.node.example.com.", Text: "value"},
		libdns.Address{Name: "node"},
	} {
		_, err := p.AppendRecords(t.Context(), "example.com", []libdns.Record{record})
		require.Error(t, err)
		_, err = p.DeleteRecords(t.Context(), "example.com", []libdns.Record{record})
		require.Error(t, err)
	}

	_, err := p.AppendRecords(t.Context(), "", acmeTXT("node", "challenge"))
	require.Error(t, err)
}

func TestTencentCreatedIDIsBoundToRecord(t *testing.T) {
	for _, change := range []string{"zone", "name", "value"} {
		t.Run(change, func(t *testing.T) {
			lookedUp := false
			p := mockTencent(t, func(action string, _ map[string]any) (int, string) {
				require.Equal(t, tencentcloud.DescribeRecordList, action, "must not use the stale created ID")
				lookedUp = true

				return http.StatusOK, `{"Response":{"RecordList":[]}}`
			})

			record := libdns.TXT{Name: "_acme-challenge.node", Text: "challenge", ProviderData: tencentRecordID{
				id: 42, zone: "example.com", name: "_acme-challenge.node", value: "challenge",
			}}
			zone := "example.com"

			switch change {
			case "zone":
				zone = "other.example.com"
			case "name":
				record.Name = "_acme-challenge.other"
			case "value":
				record.Text = "other"
			}

			_, err := p.DeleteRecords(t.Context(), zone, []libdns.Record{record})
			require.NoError(t, err)
			assert.True(t, lookedUp)
		})
	}
}

func TestTencentApexAndMissingCreatedID(t *testing.T) {
	p := mockTencent(t, func(action string, input map[string]any) (int, string) {
		require.Equal(t, tencentcloud.CreateRecord, action)
		assert.Equal(t, "@", input["SubDomain"])

		return http.StatusOK, `{"Response":{}}`
	})

	_, err := p.AppendRecords(t.Context(), "example.com.", []libdns.Record{libdns.TXT{Text: "challenge"}})
	require.ErrorContains(t, err, "missing record ID")
}

func TestTencentErrorsDoNotLeakCredentials(t *testing.T) {
	for _, action := range []string{tencentcloud.CreateRecord, tencentcloud.DescribeRecordList, tencentcloud.DeleteRecord} {
		for _, tc := range []struct {
			name   string
			status int
			body   string
		}{
			{"API error on HTTP 200", 200, `{"Response":{"Error":{"Code":"marker-id","Message":"marker-key marker-session"}}}`},
			{"HTTP error", 403, "marker-id marker-key marker-session"},
			{"malformed JSON", 200, "marker-id marker-key marker-session"},
			{"missing envelope", 200, `{}`},
			{"null envelope", 200, `{"Response":null}`},
		} {
			t.Run(action+"/"+tc.name, func(t *testing.T) {
				p := mockTencent(t, func(string, map[string]any) (int, string) { return tc.status, tc.body })
				_, err := p.request(t.Context(), action, struct{}{})
				require.ErrorContains(t, err, action)
				assert.NotContains(t, err.Error(), "marker-")
			})
		}
	}

	p := &tencentDNS{client: &http.Client{Transport: tencentTransport(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("marker-id marker-key marker-session")
	})}}
	_, err := p.AppendRecords(t.Context(), "example.com", acmeTXT("node", "challenge"))
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "marker-")

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = p.AppendRecords(ctx, "example.com", acmeTXT("node", "challenge"))
	require.ErrorIs(t, err, context.Canceled)
}

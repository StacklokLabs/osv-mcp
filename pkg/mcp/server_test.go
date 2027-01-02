package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/StacklokLabs/osv-mcp/pkg/osv"
)

const (
	testVulnID      = "TEST-2023-001"
	testVulnSummary = "Test vulnerability"
	testEcosystem   = "npm"
	testVersion     = "1.0.0"
)

// mockOSVClient is a mock implementation of the OSV client for testing
type mockOSVClient struct {
	queryFunc            func(ctx context.Context, req osv.QueryRequest) (*osv.QueryResponse, error)
	queryBatchFunc       func(ctx context.Context, req osv.QueryBatchRequest) (*osv.QueryBatchResponse, error)
	getVulnerabilityFunc func(ctx context.Context, id string) (*osv.Vulnerability, error)
}

func (m *mockOSVClient) Query(ctx context.Context, req osv.QueryRequest) (*osv.QueryResponse, error) {
	return m.queryFunc(ctx, req)
}

func (m *mockOSVClient) QueryBatch(ctx context.Context, req osv.QueryBatchRequest) (*osv.QueryBatchResponse, error) {
	return m.queryBatchFunc(ctx, req)
}

func (m *mockOSVClient) GetVulnerability(ctx context.Context, id string) (*osv.Vulnerability, error) {
	return m.getVulnerabilityFunc(ctx, id)
}

// newMockOSVClient creates a new mock OSV client with default implementations
func newMockOSVClient() *mockOSVClient {
	return &mockOSVClient{
		queryFunc: func(ctx context.Context, req osv.QueryRequest) (*osv.QueryResponse, error) {
			_, _ = ctx, req
			return &osv.QueryResponse{
				Vulns: []osv.Vulnerability{
					{
						ID:       testVulnID,
						Summary:  testVulnSummary,
						Modified: time.Now(),
					},
				},
			}, nil
		},
		queryBatchFunc: func(ctx context.Context, req osv.QueryBatchRequest) (*osv.QueryBatchResponse, error) {
			_, _ = ctx, req
			return &osv.QueryBatchResponse{
				Results: []osv.BatchQueryResult{
					{
						Vulns: []struct {
							ID       string    `json:"id"`
							Modified time.Time `json:"modified"`
						}{
							{
								ID:       testVulnID,
								Modified: time.Now(),
							},
						},
					},
				},
			}, nil
		},
		getVulnerabilityFunc: func(ctx context.Context, id string) (*osv.Vulnerability, error) {
			_, _ = ctx, id
			return &osv.Vulnerability{
				ID:       testVulnID,
				Summary:  testVulnSummary,
				Modified: time.Now(),
			}, nil
		},
	}
}

// getTextContent extracts the text content from a CallToolResult
func getTextContent(result *mcp.CallToolResult) string {
	if len(result.Content) == 0 {
		return ""
	}

	textContent, ok := mcp.AsTextContent(result.Content[0])
	if !ok {
		return ""
	}

	return textContent.Text
}

func TestHandleQueryVulnerability(t *testing.T) {
	// Create mock OSV client
	mockClient := newMockOSVClient()

	// Set up expected query parameters
	expectedPackageName := "test-package"
	expectedEcosystem := testEcosystem
	expectedVersion := "1.0.0"

	// Override query function to check parameters
	mockClient.queryFunc = func(ctx context.Context, req osv.QueryRequest) (*osv.QueryResponse, error) {
		_, _ = ctx, req
		assert.Equal(t, expectedPackageName, req.Package.Name)
		assert.Equal(t, expectedEcosystem, req.Package.Ecosystem)
		assert.Equal(t, expectedVersion, req.Version)

		return &osv.QueryResponse{
			Vulns: []osv.Vulnerability{
				{
					ID:       testVulnID,
					Summary:  testVulnSummary,
					Modified: time.Now(),
				},
			},
		}, nil
	}

	// Create server with mock client
	server := NewServer(WithOSVClient(mockClient))

	// Create tool request
	request := mcp.CallToolRequest{}
	request.Params.Arguments = map[string]interface{}{
		argPackageName: expectedPackageName,
		argEcosystem:   expectedEcosystem,
		argVersion:     expectedVersion,
	}

	// Call handler
	result, err := server.handleQueryVulnerability(context.Background(), request)

	// Check result
	require.NoError(t, err)
	require.NotNil(t, result)
	assert.False(t, result.IsError)

	// Get text content
	text := getTextContent(result)
	assert.NotEmpty(t, text)

	// Parse result text as JSON
	var response osv.QueryResponse
	err = json.Unmarshal([]byte(text), &response)
	require.NoError(t, err)

	// Check response
	assert.Len(t, response.Vulns, 1)
	assert.Equal(t, testVulnID, response.Vulns[0].ID)
	assert.Equal(t, testVulnSummary, response.Vulns[0].Summary)
}

func TestHandleQueryVulnerabilityWithPURL(t *testing.T) {
	// Create mock OSV client
	mockClient := newMockOSVClient()

	// Set up expected query parameters
	expectedPURL := "pkg:npm/test-package@1.0.0"

	// Override query function to check parameters
	mockClient.queryFunc = func(ctx context.Context, req osv.QueryRequest) (*osv.QueryResponse, error) {
		_, _ = ctx, req
		assert.Equal(t, expectedPURL, req.Package.PURL)
		assert.Empty(t, req.Package.Name)
		assert.Empty(t, req.Package.Ecosystem)

		return &osv.QueryResponse{
			Vulns: []osv.Vulnerability{
				{
					ID:       testVulnID,
					Summary:  testVulnSummary,
					Modified: time.Now(),
				},
			},
		}, nil
	}

	// Create server with mock client
	server := NewServer(WithOSVClient(mockClient))

	// Create tool request
	request := mcp.CallToolRequest{}
	request.Params.Arguments = map[string]interface{}{
		argPurl: expectedPURL,
	}

	// Call handler
	result, err := server.handleQueryVulnerability(context.Background(), request)

	// Check result
	require.NoError(t, err)
	require.NotNil(t, result)
	assert.False(t, result.IsError)
	assert.NotEmpty(t, getTextContent(result))
}

func TestHandleQueryVulnerabilityWithCommit(t *testing.T) {
	// Create mock OSV client
	mockClient := newMockOSVClient()

	// Set up expected query parameters
	expectedCommit := "abcdef1234567890"

	// Override query function to check parameters
	mockClient.queryFunc = func(ctx context.Context, req osv.QueryRequest) (*osv.QueryResponse, error) {
		_, _ = ctx, req
		assert.Equal(t, expectedCommit, req.Commit)
		assert.Empty(t, req.Version)

		return &osv.QueryResponse{
			Vulns: []osv.Vulnerability{
				{
					ID:       testVulnID,
					Summary:  testVulnSummary,
					Modified: time.Now(),
				},
			},
		}, nil
	}

	// Create server with mock client
	server := NewServer(WithOSVClient(mockClient))

	// Create tool request
	request := mcp.CallToolRequest{}
	request.Params.Arguments = map[string]interface{}{
		argCommit: expectedCommit,
	}

	// Call handler
	result, err := server.handleQueryVulnerability(context.Background(), request)

	// Check result
	require.NoError(t, err)
	require.NotNil(t, result)
	assert.False(t, result.IsError)
	assert.NotEmpty(t, getTextContent(result))
}

func TestHandleQueryVulnerabilitiesBatch(t *testing.T) {
	// Create mock OSV client
	mockClient := newMockOSVClient()

	// Override query batch function to check parameters
	mockClient.queryBatchFunc = func(ctx context.Context, req osv.QueryBatchRequest) (*osv.QueryBatchResponse, error) {
		_, _ = ctx, req
		assert.Len(t, req.Queries, 2)
		assert.Equal(t, "test-package-1", req.Queries[0].Package.Name)
		assert.Equal(t, testEcosystem, req.Queries[0].Package.Ecosystem)
		assert.Equal(t, "1.0.0", req.Queries[0].Version)
		assert.Equal(t, "test-package-2", req.Queries[1].Package.Name)
		assert.Equal(t, testEcosystem, req.Queries[1].Package.Ecosystem)
		assert.Equal(t, "2.0.0", req.Queries[1].Version)

		return &osv.QueryBatchResponse{
			Results: []osv.BatchQueryResult{
				{
					Vulns: []struct {
						ID       string    `json:"id"`
						Modified time.Time `json:"modified"`
					}{
						{
							ID:       testVulnID,
							Modified: time.Now(),
						},
					},
				},
				{
					Vulns: []struct {
						ID       string    `json:"id"`
						Modified time.Time `json:"modified"`
					}{
						{
							ID:       "TEST-2023-002",
							Modified: time.Now(),
						},
					},
				},
			},
		}, nil
	}

	// Create server with mock client
	server := NewServer(WithOSVClient(mockClient))

	// Create tool request
	request := mcp.CallToolRequest{}
	request.Params.Arguments = map[string]interface{}{
		"queries": []interface{}{
			map[string]interface{}{
				argPackageName: "test-package-1",
				argEcosystem:   testEcosystem,
				argVersion:     "1.0.0",
			},
			map[string]interface{}{
				argPackageName: "test-package-2",
				argEcosystem:   testEcosystem,
				argVersion:     "2.0.0",
			},
		},
	}

	// Call handler
	result, err := server.handleQueryVulnerabilitiesBatch(context.Background(), request)

	// Check result
	require.NoError(t, err)
	require.NotNil(t, result)
	assert.False(t, result.IsError)

	// Get text content
	text := getTextContent(result)
	assert.NotEmpty(t, text)

	// Parse result text as JSON
	var response osv.QueryBatchResponse
	err = json.Unmarshal([]byte(text), &response)
	require.NoError(t, err)

	// Check response
	assert.Len(t, response.Results, 2)
	assert.Len(t, response.Results[0].Vulns, 1)
	assert.Equal(t, testVulnID, response.Results[0].Vulns[0].ID)
	assert.Len(t, response.Results[1].Vulns, 1)
	assert.Equal(t, "TEST-2023-002", response.Results[1].Vulns[0].ID)
}

func TestHandleGetVulnerability(t *testing.T) {
	// Create mock OSV client
	mockClient := newMockOSVClient()

	// Set up expected query parameters
	expectedID := testVulnID

	// Override get vulnerability function to check parameters
	mockClient.getVulnerabilityFunc = func(ctx context.Context, id string) (*osv.Vulnerability, error) {
		_ = ctx
		assert.Equal(t, expectedID, id)

		return &osv.Vulnerability{
			ID:       expectedID,
			Summary:  testVulnSummary,
			Details:  "This is a test vulnerability",
			Modified: time.Now(),
		}, nil
	}

	// Create server with mock client
	server := NewServer(WithOSVClient(mockClient))

	// Create tool request
	request := mcp.CallToolRequest{}
	request.Params.Arguments = map[string]interface{}{
		argID: expectedID,
	}

	// Call handler
	result, err := server.handleGetVulnerability(context.Background(), request)

	// Check result
	require.NoError(t, err)
	require.NotNil(t, result)
	assert.False(t, result.IsError)

	// Get text content
	text := getTextContent(result)
	assert.NotEmpty(t, text)

	// Parse result text as JSON
	var vuln osv.Vulnerability
	err = json.Unmarshal([]byte(text), &vuln)
	require.NoError(t, err)

	// Check response
	assert.Equal(t, expectedID, vuln.ID)
	assert.Equal(t, testVulnSummary, vuln.Summary)
	assert.Equal(t, "This is a test vulnerability", vuln.Details)
}

func TestToolDefinitions(t *testing.T) {
	t.Parallel()

	server := NewServer(WithOSVClient(newMockOSVClient()))
	tools := server.mcpServer.ListTools()
	require.Len(t, tools, 3)

	for name, st := range tools {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tool := st.Tool
			assert.NotEmpty(t, tool.Title, "tool %s should have a title", name)
			assert.Equal(t, tool.Title, tool.Annotations.Title, "tool %s title and annotation title should match", name)
			require.NotNil(t, tool.Annotations.ReadOnlyHint)
			assert.True(t, *tool.Annotations.ReadOnlyHint, "tool %s should be read-only", name)
			require.NotNil(t, tool.Annotations.DestructiveHint)
			assert.False(t, *tool.Annotations.DestructiveHint, "tool %s should not be destructive", name)
			require.NotNil(t, tool.Annotations.IdempotentHint)
			assert.True(t, *tool.Annotations.IdempotentHint, "tool %s should be idempotent", name)
			require.NotNil(t, tool.Annotations.OpenWorldHint)
			assert.True(t, *tool.Annotations.OpenWorldHint, "tool %s should be open-world", name)
		})
	}
}

func TestHandleQueryVulnerabilitiesBatchValidation(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		queries []interface{}
		wantErr string
	}{
		{
			name:    "empty queries",
			queries: []interface{}{},
			wantErr: "must contain at least one query",
		},
		{
			name: "query without package or commit",
			queries: []interface{}{
				map[string]interface{}{argPackageName: "pkg", argEcosystem: testEcosystem, argVersion: testVersion},
				map[string]interface{}{argVersion: testVersion},
			},
			wantErr: "must be specified in query 1",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			mockClient := newMockOSVClient()
			mockClient.queryBatchFunc = func(context.Context, osv.QueryBatchRequest) (*osv.QueryBatchResponse, error) {
				t.Error("OSV API should not be called for invalid input")
				return nil, nil
			}
			server := NewServer(WithOSVClient(mockClient))

			request := mcp.CallToolRequest{}
			request.Params.Arguments = map[string]interface{}{"queries": tt.queries}

			result, err := server.handleQueryVulnerabilitiesBatch(context.Background(), request)
			require.NoError(t, err)
			require.NotNil(t, result)
			assert.True(t, result.IsError)
			assert.Contains(t, getTextContent(result), tt.wantErr)
		})
	}
}

func TestServerVersion(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		opts []ServerOption
		want string
	}{
		{name: "default", want: DefaultVersion},
		{name: "WithVersion", opts: []ServerOption{WithVersion("1.2.3")}, want: "1.2.3"},
		{name: "empty WithVersion keeps default", opts: []ServerOption{WithVersion("")}, want: DefaultVersion},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			s := NewServer(tt.opts...)
			resp := s.mcpServer.HandleMessage(context.Background(), json.RawMessage(
				`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{`+
					`"protocolVersion":"2025-06-18","capabilities":{},`+
					`"clientInfo":{"name":"test","version":"0.0.1"}}}`))

			raw, err := json.Marshal(resp)
			require.NoError(t, err)
			var msg struct {
				Result struct {
					ServerInfo struct {
						Version string `json:"version"`
					} `json:"serverInfo"`
				} `json:"result"`
			}
			require.NoError(t, json.Unmarshal(raw, &msg))
			assert.Equal(t, tt.want, msg.Result.ServerInfo.Version)
		})
	}
}

func makeTestBatchQueries(n int) []interface{} {
	queries := make([]interface{}, n)
	for i := range queries {
		queries[i] = map[string]interface{}{
			argPackageName: "pkg",
			argEcosystem:   testEcosystem,
			argVersion:     testVersion,
		}
	}
	return queries
}

func TestHandleQueryVulnerabilitiesBatchLimit(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		opts      []ServerOption
		batchSize int
		wantErr   string
		wantLimit int
	}{
		{
			name:      "default limit allows exact max",
			batchSize: DefaultMaxBatchSize,
			wantLimit: DefaultMaxBatchSize,
		},
		{
			name:      "default limit rejects over max",
			batchSize: DefaultMaxBatchSize + 1,
			wantErr:   "contains 1001 queries, maximum allowed is 1000",
			wantLimit: DefaultMaxBatchSize,
		},
		{
			name:      "custom limit allows exact max",
			opts:      []ServerOption{WithMaxBatchSize(2)},
			batchSize: 2,
			wantLimit: 2,
		},
		{
			name:      "custom limit rejects over max",
			opts:      []ServerOption{WithMaxBatchSize(2)},
			batchSize: 3,
			wantErr:   "contains 3 queries, maximum allowed is 2",
			wantLimit: 2,
		},
		{
			name:      "zero limit keeps default",
			opts:      []ServerOption{WithMaxBatchSize(0)},
			batchSize: 1,
			wantLimit: DefaultMaxBatchSize,
		},
		{
			name:      "negative limit keeps default",
			opts:      []ServerOption{WithMaxBatchSize(-5)},
			batchSize: 1,
			wantLimit: DefaultMaxBatchSize,
		},
		{
			name:      "over max limit keeps default",
			opts:      []ServerOption{WithMaxBatchSize(DefaultMaxBatchSize + 1)},
			batchSize: 1,
			wantLimit: DefaultMaxBatchSize,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			called := false
			mockClient := newMockOSVClient()
			mockClient.queryBatchFunc = func(_ context.Context, req osv.QueryBatchRequest) (*osv.QueryBatchResponse, error) {
				called = true
				assert.Len(t, req.Queries, tt.batchSize)
				return &osv.QueryBatchResponse{}, nil
			}

			opts := append([]ServerOption{WithOSVClient(mockClient)}, tt.opts...)
			s := NewServer(opts...)
			assert.Equal(t, tt.wantLimit, s.maxBatchSize)

			tools := s.mcpServer.ListTools()
			batchTool, ok := tools["query_vulnerabilities_batch"]
			require.True(t, ok)
			var schema struct {
				Properties struct {
					Queries struct {
						MaxItems int `json:"maxItems"`
					} `json:"queries"`
				} `json:"properties"`
			}
			require.NoError(t, json.Unmarshal(batchTool.Tool.RawInputSchema, &schema))
			assert.Equal(t, tt.wantLimit, schema.Properties.Queries.MaxItems)

			request := mcp.CallToolRequest{}
			request.Params.Arguments = map[string]interface{}{
				"queries": makeTestBatchQueries(tt.batchSize),
			}

			result, err := s.handleQueryVulnerabilitiesBatch(context.Background(), request)
			require.NoError(t, err)
			require.NotNil(t, result)

			if tt.wantErr != "" {
				assert.True(t, result.IsError)
				assert.Contains(t, getTextContent(result), tt.wantErr)
				assert.False(t, called, "OSV API should not be called when batch exceeds limit")
				return
			}

			assert.False(t, result.IsError)
			assert.True(t, called)
		})
	}
}

func TestHTTPStreamHandler(t *testing.T) {
	t.Parallel()

	s := NewServer(WithOSVClient(newMockOSVClient()))
	handler := s.httpStreamHandler()

	t.Run("GET /healthz returns 200 ok", func(t *testing.T) {
		t.Parallel()

		req := httptest.NewRequest(http.MethodGet, "http://localhost/healthz", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, "text/plain; charset=utf-8", rec.Header().Get("Content-Type"))
		assert.Equal(t, "ok\n", rec.Body.String())
	})

	t.Run("POST /healthz returns 405", func(t *testing.T) {
		t.Parallel()

		req := httptest.NewRequest(http.MethodPost, "http://localhost/healthz", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusMethodNotAllowed, rec.Code)
	})

	t.Run("POST /mcp serves initialize request", func(t *testing.T) {
		t.Parallel()

		body := []byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{` +
			`"protocolVersion":"2025-06-18","capabilities":{},` +
			`"clientInfo":{"name":"test","version":"0.0.1"}}}`)
		req := httptest.NewRequest(http.MethodPost, "http://localhost/mcp", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)
		var msg struct {
			Result struct {
				ServerInfo struct {
					Name string `json:"name"`
				} `json:"serverInfo"`
			} `json:"result"`
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &msg))
		assert.Equal(t, ServerName, msg.Result.ServerInfo.Name)
	})
}

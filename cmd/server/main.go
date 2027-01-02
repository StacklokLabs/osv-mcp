// Package main provides the entry point for the OSV MCP Server.
package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"

	"github.com/StacklokLabs/osv-mcp/pkg/mcp"
	"github.com/StacklokLabs/osv-mcp/pkg/osv"
)

// devVersion is reported when no release version is available.
const devVersion = "dev"

// version is set at build time with -X main.version=<version>. See .ko.yaml.
var version = devVersion

// TransportMode defines the type for transport modes used by the MCP server.
type TransportMode string

const (
	// TransportSSE represents the Server-Sent Events transport mode.
	TransportSSE TransportMode = "sse"
	// TransportHTTPStream represents the HTTP streaming transport mode.
	TransportHTTPStream TransportMode = "streamable-http"
)

func getTransportMode() (TransportMode, error) {
	mode := strings.ToLower(strings.TrimSpace(os.Getenv("MCP_TRANSPORT")))
	if mode == "" {
		return TransportHTTPStream, nil // default
	}

	switch TransportMode(mode) {
	case TransportSSE, TransportHTTPStream:
		return TransportMode(mode), nil
	default:
		return "", fmt.Errorf("invalid MCP_TRANSPORT: %q (allowed: sse, streamable-http)", mode)
	}
}

// getMCPServerPort returns the port number from MCP_PORT environment variable.
// If the environment variable is not set or contains an invalid value,
// it returns the default port 8080.
func getMCPServerPort() string {
	port := "8080"
	if envPort := os.Getenv("MCP_PORT"); envPort != "" {
		if portNum, err := strconv.Atoi(envPort); err == nil {
			if portNum >= 0 && portNum <= 65535 {
				port = envPort
			} else {
				log.Printf("Invalid MCP_PORT value: %d (must be between 0 and 65535), using default port 8080", portNum)
			}
		} else {
			log.Print("Invalid MCP_PORT value (must be a valid number), using default port 8080")
		}
	}
	return port
}

// getMaxBatchSize returns the maximum batch size from MCP_MAX_BATCH_SIZE.
// If unset or invalid, it returns mcp.DefaultMaxBatchSize.
func getMaxBatchSize() int {
	envLimit := os.Getenv("MCP_MAX_BATCH_SIZE")
	if envLimit == "" {
		return mcp.DefaultMaxBatchSize
	}
	limit, err := strconv.Atoi(envLimit)
	if err != nil || limit <= 0 || limit > mcp.DefaultMaxBatchSize {
		log.Printf("Invalid MCP_MAX_BATCH_SIZE value (must be an integer between 1 and %d), using default %d", mcp.DefaultMaxBatchSize, mcp.DefaultMaxBatchSize)
		return mcp.DefaultMaxBatchSize
	}
	return limit
}

// resolveVersion returns the server version to report to clients. It prefers
// the version set by ldflags. Otherwise it falls back to the module version
// recorded by `go install module@version`, and finally to "dev".
func resolveVersion(ldflagsVersion string, readBuildInfo func() (*debug.BuildInfo, bool)) string {
	if ldflagsVersion != "" && ldflagsVersion != devVersion {
		return ldflagsVersion
	}
	if info, ok := readBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return strings.TrimPrefix(info.Main.Version, "v")
	}
	return devVersion
}

func main() {
	// Get port from environment variable or use default
	port := getMCPServerPort()

	// Parse command-line flags
	addr := flag.String("addr", ":"+port, "Address to listen on")
	flag.Parse()

	mode, err := getTransportMode()
	if err != nil {
		log.Fatalf("Error getting transport mode: %v", err)
	}

	// Create OSV client
	osvClient := osv.NewClient()

	// Create MCP server
	mcpServer := mcp.NewServer(
		mcp.WithOSVClient(osvClient),
		mcp.WithVersion(resolveVersion(version, debug.ReadBuildInfo)),
		mcp.WithMaxBatchSize(getMaxBatchSize()),
	)

	// Handle signals for graceful shutdown
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)

	// Start server in a goroutine
	errChan := make(chan error, 1)
	go func() {
		switch mode {
		case TransportHTTPStream:
			errChan <- mcpServer.ServeHTTPStream(*addr)
		case TransportSSE:
			errChan <- mcpServer.ServeSSE(*addr)
		}
	}()

	// Wait for signal or error
	select {
	case err := <-errChan:
		if err != nil {
			log.Fatalf("Server error: %v", err)
		}
	case sig := <-sigChan:
		log.Printf("Received signal: %v", sig)
	}

	log.Println("Shutting down server")
}

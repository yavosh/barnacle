package httpd_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ataca/depot/internal/blob"
	"github.com/ataca/depot/internal/certmgr"
	"github.com/ataca/depot/internal/clients"
	"github.com/ataca/depot/internal/httpd"
	"github.com/ataca/depot/internal/scan"
	"github.com/ataca/depot/internal/store"
	"github.com/ataca/depot/internal/upload"
)

const (
	preflightHit       = "Quarterly office stationery receipt A\n"
	preflightMiss      = "Quarterly office stationery receipt B\n"
	preflightName      = "Barnacle.Depot.Receipt"
	preflightSignature = preflightName + ".UNOFFICIAL"
	preflightOwner     = "local-receipts"
)

func startPreflightClamd(t *testing.T, executable string) *scan.Clamd {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "bdep-")
	if err != nil {
		t.Fatal("create private daemon directory")
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	db := filepath.Join(dir, "db")
	if err = os.Mkdir(db, 0700); err != nil {
		t.Fatal("create private database directory")
	}
	digest := md5.Sum([]byte(preflightHit))
	rule := fmt.Sprintf("%x:%d:%s\n", digest, len(preflightHit), preflightName)
	if err = os.WriteFile(filepath.Join(db, "receipt.hdb"), []byte(rule), 0600); err != nil {
		t.Fatal("write harmless local receipt rule")
	}
	socket := filepath.Join(dir, "socket")
	config := filepath.Join(dir, "clamd.conf")
	options := fmt.Sprintf("Foreground yes\nDatabaseDirectory %s\nLocalSocket %s\nLocalSocketMode 600\nDisableCache yes\nSelfCheck 0\nStreamMaxLength 1K\n", db, socket)
	if err = os.WriteFile(config, []byte(options), 0600); err != nil {
		t.Fatal("write private daemon config")
	}
	log, err := os.Create(filepath.Join(dir, "daemon.log"))
	if err != nil {
		t.Fatal("open private daemon log")
	}
	cmd := exec.Command(executable, "--config-file", config)
	cmd.Stdout, cmd.Stderr = log, log
	if err = cmd.Start(); err != nil {
		_ = log.Close()
		t.Fatal("start private daemon")
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		_ = log.Close()
	})
	client := scan.NewClamd("unix:"+socket, 5*time.Second)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	for {
		pingErr := client.Ping(ctx)
		if pingErr == nil {
			break
		}
		if ctx.Err() != nil {
			t.Fatalf("%s PING: expected %q; last client error: %v", executable, "PONG", pingErr)
		}
		time.Sleep(25 * time.Millisecond)
	}
	conn, err := net.DialTimeout("unix", socket, time.Second)
	if err != nil {
		t.Fatalf("%s dial VERSION: %v", executable, err)
	}
	defer conn.Close()
	if err = conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("%s set VERSION deadline: %v", executable, err)
	}
	if _, err = conn.Write([]byte("zVERSION\x00")); err != nil {
		t.Fatalf("%s send VERSION: %v", executable, err)
	}
	reply, err := io.ReadAll(io.LimitReader(conn, 256))
	const expectedVersion = "ClamAV 1.4.3\x00"
	if err != nil || string(reply) != expectedVersion {
		t.Fatalf("%s VERSION: got %q, want %q, error: %v", executable, reply, expectedVersion, err)
	}
	return client
}

// All key material is generated in memory for this private test only.
type preflightTLS struct {
	server, client *tls.Config
	clientCert     *x509.Certificate
}

func makePreflightTLS(t *testing.T) preflightTLS {
	t.Helper()
	now := time.Now()
	newKey := func() *ecdsa.PrivateKey {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal("generate ephemeral TLS key")
		}
		return key
	}
	caKey := newKey()
	caTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Depot private test CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal("create ephemeral test CA")
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal("parse ephemeral test CA")
	}
	issue := func(serial int64, cn string, usage x509.ExtKeyUsage, ips []net.IP) (tls.Certificate, *x509.Certificate) {
		key := newKey()
		template := &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn},
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(12 * time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
			IPAddresses: ips,
		}
		der, err := x509.CreateCertificate(rand.Reader, template, ca, &key.PublicKey, caKey)
		if err != nil {
			t.Fatal("create ephemeral leaf certificate")
		}
		leaf, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal("parse ephemeral leaf certificate")
		}
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, leaf
	}
	serverCert, _ := issue(2, "Depot private HTTPS", x509.ExtKeyUsageServerAuth, []net.IP{net.IPv4(127, 0, 0, 1)})
	clientCert, leaf := issue(3, preflightOwner, x509.ExtKeyUsageClientAuth, nil)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	return preflightTLS{
		server: &tls.Config{Certificates: []tls.Certificate{serverCert}, ClientAuth: tls.RequireAndVerifyClientCert,
			ClientCAs: roots, MinVersion: tls.VersionTLS12},
		client:     &tls.Config{Certificates: []tls.Certificate{clientCert}, RootCAs: roots, MinVersion: tls.VersionTLS12},
		clientCert: leaf,
	}
}

type httpsFixture struct {
	store           *store.SQLite
	blob            *blob.VFS
	clients         *clients.Registry
	dbPath, blobDir string
	now             time.Time
}

func newHTTPSFixture(t *testing.T, cert *x509.Certificate) httpsFixture {
	t.Helper()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "depot.db")
	st, err := store.NewSQLite(t.Context(), dbPath)
	if err != nil {
		t.Fatal("open private SQLite store")
	}
	t.Cleanup(func() { _ = st.Close() })
	blobDir := filepath.Join(dir, "blobs")
	vfs, err := blob.Open(t.Context(), blob.OpenOptions{DiskDir: blobDir})
	if err != nil {
		t.Fatal("open private disk backend")
	}
	now := time.Now().UTC().Truncate(time.Second)
	// Record public certificate material only, then use the real registry.
	_, err = st.RecordClientCert(t.Context(), &store.ClientCert{
		Serial: certmgr.SerialHex(cert), ClientCN: cert.Subject.CommonName,
		Fingerprint: certmgr.Fingerprint(cert), KeyType: certmgr.KeyTypeName(cert.PublicKey),
		NotBefore: cert.NotBefore, NotAfter: cert.NotAfter, CertPEM: certmgr.EncodeCertPEM(cert),
	}, now)
	if err != nil {
		t.Fatal("record ephemeral public client certificate")
	}
	registry := clients.New(st, nil)
	if err = registry.Refresh(t.Context()); err != nil || !registry.Known(preflightOwner) ||
		registry.Check(preflightOwner, certmgr.SerialHex(cert)) != nil {
		t.Fatal("private certificate registry did not accept registered client")
	}
	return httpsFixture{st, vfs, registry, dbPath, blobDir, now}
}

type httpsEndpoint struct {
	client *http.Client
	base   string
	stop   func()
}

func startHTTPSAPI(t *testing.T, f httpsFixture, scanner *scan.Clamd, material preflightTLS) httpsEndpoint {
	t.Helper()
	progress := upload.NewRegistry()
	service := &upload.Service{Store: f.store, Blob: f.blob, Scanner: scanner, Registry: progress,
		QuarantineTTL: 2 * time.Hour, PendingTTL: time.Hour, Now: func() time.Time { return f.now }}
	api := httpd.NewAPI(httpd.APIDeps{
		Store: f.store, Uploads: service, Progress: progress, BaseURL: "https://127.0.0.1",
		MaxFileSize: 16 << 10, OwnerLimits: f.clients, DefaultTTL: 24 * time.Hour, MaxTTL: 48 * time.Hour,
	})
	server := httpd.New(httpd.Options{
		Addr: "127.0.0.1:0", TLS: material.server.Clone(), APIHandler: api, Clients: f.clients,
	})
	ctx, cancel := context.WithCancel(t.Context())
	if err := server.Listen(ctx); err != nil {
		cancel()
		t.Fatal("bind private HTTPS loopback listener")
	}
	addr := server.Addr(httpd.ListenerMain)
	host, _, err := net.SplitHostPort(addr)
	if err != nil || net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() {
		cancel()
		t.Fatal("HTTPS listener is not private loopback")
	}
	done := make(chan error, 1)
	go func() { done <- server.Serve(ctx) }()
	transport := &http.Transport{
		TLSClientConfig: material.client.Clone(),
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, _, err := net.SplitHostPort(address)
			if err != nil || net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() {
				return nil, fmt.Errorf("test client requires private loopback")
			}
			return (&net.Dialer{}).DialContext(ctx, network, address)
		},
	}
	client := &http.Client{Transport: transport, Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	stop := sync.OnceFunc(func() {
		transport.CloseIdleConnections()
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error("private HTTPS server shutdown failed")
			}
		case <-time.After(10 * time.Second):
			t.Error("private HTTPS server did not stop")
		}
	})
	t.Cleanup(stop)
	return httpsEndpoint{client, "https://" + addr, stop}
}

type ownerReply struct {
	ID            string    `json:"id"`
	Error         string    `json:"error"`
	Message       string    `json:"message"`
	Verdict       string    `json:"verdict"`
	Signature     string    `json:"signature"`
	State         string    `json:"state"`
	Servable      *bool     `json:"servable"`
	Size          int64     `json:"size"`
	ReceivedBytes int64     `json:"received_bytes"`
	ExpiresAt     time.Time `json:"expires_at"`
	Token         string    `json:"token"`
	URL           string    `json:"url"`
}

func (endpoint httpsEndpoint) request(t *testing.T, method, path, body string, headers map[string]string, want int) (ownerReply, http.Header) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, endpoint.base+path, strings.NewReader(body))
	if err != nil {
		t.Fatal("construct private owner API request")
	}
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	resp, err := endpoint.client.Do(req)
	if err != nil {
		t.Fatalf("%s owner API request failed", method)
	}
	defer resp.Body.Close()
	// The client verifies the server certificate; the server verifies the client.
	if resp.TLS == nil || len(resp.TLS.VerifiedChains) == 0 {
		t.Fatal("HTTPS peer verification missing")
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		t.Fatal("read private owner response")
	}
	var reply ownerReply
	if len(raw) > 0 && json.Unmarshal(raw, &reply) != nil {
		t.Fatal("invalid owner API JSON response")
	}
	if resp.StatusCode != want {
		t.Fatalf("%s owner API status %d, want %d (error code %q)", method, resp.StatusCode, want, reply.Error)
	}
	return reply, resp.Header.Clone()
}

func (f httpsFixture) assertRows(t *testing.T, want int) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+f.dbPath+"?mode=ro")
	if err != nil {
		t.Fatal("open private read-only SQLite count")
	}
	defer db.Close()
	var count int
	if err = db.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM files").Scan(&count); err != nil || count != want {
		t.Fatalf("private row count %d, want %d", count, want)
	}
}

func (f httpsFixture) assertNoBlobs(t *testing.T) {
	t.Helper()
	count := 0
	err := filepath.WalkDir(f.blobDir, func(_ string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			count++
		}
		return nil
	})
	if err != nil || count != 0 {
		t.Fatal("failed one-shot left private blob files")
	}
}

func (f httpsFixture) assertBody(t *testing.T, uri, want string) {
	t.Helper()
	rc, err := f.blob.Open(t.Context(), uri)
	if err != nil {
		t.Fatal("private blob missing")
	}
	defer rc.Close()
	raw, err := io.ReadAll(rc)
	if err != nil || string(raw) != want {
		t.Fatal("private blob bytes changed")
	}
}

func assertScanUnavailable(t *testing.T, r ownerReply) {
	t.Helper()
	if r.Error != "scan_unavailable" || r.Message != "upload could not be scanned" || r.ID != "" || r.Token != "" || r.URL != "" {
		t.Fatal("expected scan_unavailable response without a completed file")
	}
}

func assertServable(t *testing.T, r ownerReply, want bool) {
	t.Helper()
	if r.Servable == nil || *r.Servable != want {
		t.Fatal("unexpected owner API servable result")
	}
}

func TestBarnacleDepotHTTPSPreflight(t *testing.T) {
	pkg, err := exec.Command("dpkg-query", "-W", "-f=${Version}", "clamav-daemon").Output()
	if err != nil || string(pkg) != "1.4.3+dfsg-1" {
		t.Fatal("expected pinned Debian clamd package")
	}
	stock := startPreflightClamd(t, "/usr/sbin/clamd")
	barnacle := startPreflightClamd(t, "/bench/barnacle")
	material := makePreflightTLS(t)
	const putPath = "/api/v1/files?filename=receipt.txt&ttl=24h"
	putHeaders := map[string]string{"Content-Type": "text/plain"}
	for _, item := range []struct {
		name    string
		scanner *scan.Clamd
	}{{"stock", stock}, {"barnacle", barnacle}} {
		t.Run(item.name+"-https-quarantine", func(t *testing.T) {
			f := newHTTPSFixture(t, material.clientCert)
			api := startHTTPSAPI(t, f, item.scanner, material)
			put, _ := api.request(t, http.MethodPut, putPath, preflightHit, putHeaders, http.StatusUnprocessableEntity)
			if put.Error != "infected" || put.Message != "file rejected: malware detected" || put.ID == "" ||
				put.Verdict != store.VerdictInfected || put.Signature != preflightSignature || put.Token != "" || put.URL != "" {
				t.Fatal("quarantine response did not preserve exact synthetic signature")
			}
			get, _ := api.request(t, http.MethodGet, "/api/v1/files/"+put.ID, "", nil, http.StatusOK)
			assertServable(t, get, false)
			row, err := f.store.GetFile(t.Context(), preflightOwner, put.ID)
			if err != nil || row == nil || row.Verdict != store.VerdictInfected || row.Signature != preflightSignature ||
				row.Servable(f.now) || !row.ExpiresAt.Equal(f.now.Add(2*time.Hour)) ||
				row.Size != int64(len(preflightHit)) || get.ID != row.ID || get.Verdict != row.Verdict ||
				get.Signature != row.Signature || !get.ExpiresAt.Equal(row.ExpiresAt) {
				t.Fatal("persisted quarantine response/TTL/owner metadata mismatch")
			}
			f.assertRows(t, 1)
			f.assertBody(t, row.BodyURI, preflightHit)
		})
		t.Run(item.name+"-https-size-limit", func(t *testing.T) {
			f := newHTTPSFixture(t, material.clientCert)
			api := startHTTPSAPI(t, f, item.scanner, material)
			reply, _ := api.request(t, http.MethodPut, putPath, strings.Repeat("r", 1025), putHeaders, http.StatusServiceUnavailable)
			assertScanUnavailable(t, reply)
			f.assertRows(t, 0)
			f.assertNoBlobs(t)
		})
	}
	t.Run("stock-https-clean", func(t *testing.T) {
		f := newHTTPSFixture(t, material.clientCert)
		api := startHTTPSAPI(t, f, stock, material)
		put, _ := api.request(t, http.MethodPut, putPath, preflightMiss, putHeaders, http.StatusCreated)
		assertServable(t, put, true)
		if put.ID == "" || put.Verdict != store.VerdictClean || put.Signature != "" || put.Size != int64(len(preflightMiss)) {
			t.Fatal("stock clean response mismatch")
		}
		get, _ := api.request(t, http.MethodGet, "/api/v1/files/"+put.ID, "", nil, http.StatusOK)
		assertServable(t, get, true)
		row, err := f.store.GetFile(t.Context(), preflightOwner, put.ID)
		if err != nil || row == nil || row.Verdict != store.VerdictClean || row.Signature != "" ||
			!row.Servable(f.now) || row.Size != int64(len(preflightMiss)) ||
			get.ID != row.ID || get.Verdict != row.Verdict || !get.ExpiresAt.Equal(row.ExpiresAt) ||
			row.ExpiresAt.Before(f.now.Add(23*time.Hour)) {
			t.Fatal("persisted stock clean row mismatch")
		}
		f.assertRows(t, 1)
		f.assertBody(t, row.BodyURI, preflightMiss)
	})
	t.Run("barnacle-https-incomplete-one-shot", func(t *testing.T) {
		f := newHTTPSFixture(t, material.clientCert)
		api := startHTTPSAPI(t, f, barnacle, material)
		reply, _ := api.request(t, http.MethodPut, putPath, preflightMiss, putHeaders, http.StatusServiceUnavailable)
		assertScanUnavailable(t, reply)
		f.assertRows(t, 0)
		f.assertNoBlobs(t)
	})
	t.Run("barnacle-https-resumable-stock-retry", func(t *testing.T) {
		f := newHTTPSFixture(t, material.clientCert)
		api := startHTTPSAPI(t, f, barnacle, material)
		length := strconv.Itoa(len(preflightMiss))
		_, created := api.request(t, http.MethodPost, putPath, "", map[string]string{"Tus-Resumable": "1.0.0", "Upload-Length": length}, http.StatusCreated)
		location := created.Get("Location")
		const prefix = "/api/v1/files/"
		id, ok := strings.CutPrefix(location, prefix)
		if !ok || id == "" || strings.Contains(id, "/") || created.Get("Upload-Offset") != "0" || created.Get("Upload-Length") != length || created.Get("Tus-Resumable") != "1.0.0" {
			t.Fatal("unexpected tus creation location or offset")
		}
		patchHeaders := map[string]string{"Tus-Resumable": "1.0.0", "Content-Type": "application/offset+octet-stream", "Upload-Offset": "0"}
		reply, failed := api.request(t, http.MethodPatch, location, preflightMiss, patchHeaders, http.StatusServiceUnavailable)
		assertScanUnavailable(t, reply)
		if failed.Get("Upload-Offset") != length {
			t.Fatal("failed tus lost completed offset")
		}
		_, head := api.request(t, http.MethodHead, location, "", map[string]string{"Tus-Resumable": "1.0.0"}, http.StatusNoContent)
		if head.Get("Upload-Offset") != length || head.Get("Upload-Length") != length {
			t.Fatal("pending tus HEAD lost offset")
		}
		get, _ := api.request(t, http.MethodGet, location, "", nil, http.StatusOK)
		assertServable(t, get, false)
		pending, err := f.store.GetResumable(t.Context(), preflightOwner, id)
		if err != nil || pending == nil || pending.State != store.StatePendingUpload || pending.Verdict != "" ||
			pending.Token != "" || pending.Servable(f.now) || pending.ReceivedBytes != int64(len(preflightMiss)) ||
			get.ID != id || get.State != store.StatePendingUpload || get.ReceivedBytes != int64(len(preflightMiss)) {
			t.Fatal("incomplete tus did not retain pending owner row")
		}
		f.assertRows(t, 1)
		chunks, err := f.store.ListUploadChunks(t.Context(), id)
		if err != nil || len(chunks) != 1 || chunks[0].Offset != 0 || chunks[0].Size != int64(len(preflightMiss)) {
			t.Fatal("pending tus chunk metadata mismatch")
		}
		f.assertBody(t, chunks[0].BodyURI, preflightMiss)
		f.assertBody(t, pending.BodyURI, preflightMiss)

		// Stop only this private API. Open its same store/blob with a fresh
		// Service using real stock clamd; do not modify persisted upload rows.
		api.stop()
		retry := startHTTPSAPI(t, f, stock, material)
		patchHeaders["Upload-Offset"] = length
		_, completed := retry.request(t, http.MethodPatch, location, "", patchHeaders, http.StatusNoContent)
		if completed.Get("Upload-Offset") != length {
			t.Fatal("stock retry changed received offset")
		}
		get, _ = retry.request(t, http.MethodGet, location, "", nil, http.StatusOK)
		assertServable(t, get, true)
		row, err := f.store.GetFile(t.Context(), preflightOwner, id)
		if err != nil || row == nil || row.ID != id || row.Verdict != store.VerdictClean ||
			row.Signature != "" || !row.Servable(f.now) || row.Size != int64(len(preflightMiss)) ||
			row.ReceivedBytes != int64(len(preflightMiss)) || get.ID != id || get.Verdict != store.VerdictClean ||
			get.Signature != "" || !row.ExpiresAt.Equal(pending.ExpiresAt) {
			t.Fatal("stock same-offset retry did not preserve clean owner row")
		}
		f.assertRows(t, 1)
		f.assertBody(t, row.BodyURI, preflightMiss)
	})
}

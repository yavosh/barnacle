package upload

import (
	"bytes"
	"context"
	"crypto/md5"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ataca/depot/internal/blob"
	"github.com/ataca/depot/internal/scan"
	"github.com/ataca/depot/internal/store"
)

const (
	preflightHit        = "Quarterly office stationery receipt A\n"
	preflightMiss       = "Quarterly office stationery receipt B\n"
	preflightName       = "Barnacle.Depot.Receipt"
	preflightSignature  = preflightName + ".UNOFFICIAL"
	preflightOwner      = "local-receipts"
	preflightIncomplete = "stream: Incomplete scan: unsupported detection coverage. ERROR"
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

type preflightFixture struct {
	service   *Service
	store     *store.SQLite
	dbPath    string
	blobDir   string
	now       time.Time
	requested time.Time
}

func newPreflightFixture(t *testing.T, client *scan.Clamd) preflightFixture {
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
	service := &Service{
		Store: st, Blob: vfs, Scanner: client, Registry: NewRegistry(),
		QuarantineTTL: 2 * time.Hour, PendingTTL: time.Hour,
		Now: func() time.Time { return now },
	}
	return preflightFixture{service, st, dbPath, blobDir, now, now.Add(24 * time.Hour)}
}

func (f preflightFixture) params(body string) Params {
	return Params{OwnerCN: preflightOwner, Filename: "receipt.txt", ContentType: "text/plain", ExpiresAt: f.requested, DeclaredSize: int64(len(body))}
}

func (f preflightFixture) body(t *testing.T, uri, want string) {
	t.Helper()
	rc, err := f.service.Blob.Open(t.Context(), uri)
	if err != nil {
		t.Fatal("missing private blob")
	}
	defer rc.Close()
	body, err := io.ReadAll(rc)
	if err != nil || string(body) != want {
		t.Fatal("private blob payload changed")
	}
}

func (f preflightFixture) rows(t *testing.T, want int) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+f.dbPath+"?mode=ro")
	if err != nil {
		t.Fatal("open private read-only SQLite check")
	}
	defer db.Close()
	var count int
	if err = db.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM files").Scan(&count); err != nil || count != want {
		t.Fatalf("private file row count mismatch: want %d, got %d", want, count)
	}
}

func (f preflightFixture) noBlobs(t *testing.T) {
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
		t.Fatal("failed one-shot upload left private blob files")
	}
}

func assertPreflightIncomplete(t *testing.T, err error) {
	t.Helper()
	if !errors.Is(err, ErrScanFailed) || !strings.Contains(err.Error(), preflightIncomplete) {
		t.Fatalf("expected ErrScanFailed with %q; got %v", preflightIncomplete, err)
	}
}

func TestBarnacleDepotUploadPreflight(t *testing.T) {
	pkg, err := exec.Command("dpkg-query", "-W", "-f=${Version}", "clamav-daemon").Output()
	if err != nil || string(pkg) != "1.4.3+dfsg-1" {
		t.Fatal("expected pinned Debian clamd package")
	}
	stock := startPreflightClamd(t, "/usr/sbin/clamd")
	barnacle := startPreflightClamd(t, "/bench/barnacle")
	for _, item := range []struct {
		name   string
		client *scan.Clamd
	}{{"stock", stock}, {"barnacle", barnacle}} {
		t.Run(item.name+"-quarantine", func(t *testing.T) {
			f := newPreflightFixture(t, item.client)
			got, err := f.service.Receive(t.Context(), f.params(preflightHit), strings.NewReader(preflightHit))
			if err != nil || got == nil {
				t.Fatal("local synthetic finding did not complete quarantine")
			}
			saved, err := f.store.GetFile(t.Context(), preflightOwner, got.ID)
			if err != nil || saved == nil {
				t.Fatal("quarantine row missing")
			}
			for _, row := range []*store.File{got, saved} {
				if row.Verdict != store.VerdictInfected || row.Signature != preflightSignature ||
					!row.ExpiresAt.Equal(f.now.Add(2*time.Hour)) || row.Servable(f.now) ||
					row.Size != int64(len(preflightHit)) {
					t.Fatal("quarantine verdict, exact signature, TTL, size or nonservable check failed")
				}
			}
			f.rows(t, 1)
			f.body(t, saved.BodyURI, preflightHit)
		})
		t.Run(item.name+"-size-limit", func(t *testing.T) {
			f := newPreflightFixture(t, item.client)
			body := strings.Repeat("r", 1025)
			got, err := f.service.Receive(t.Context(), f.params(body), strings.NewReader(body))
			if got != nil || !errors.Is(err, ErrScanFailed) || !strings.Contains(err.Error(), "size limit exceeded") {
				t.Fatal("expected configured stream-size ErrScanFailed")
			}
			f.rows(t, 0)
			f.noBlobs(t)
		})
	}
	t.Run("stock-clean", func(t *testing.T) {
		f := newPreflightFixture(t, stock)
		got, err := f.service.Receive(t.Context(), f.params(preflightMiss), strings.NewReader(preflightMiss))
		if err != nil || got == nil {
			t.Fatal("stock ordinary miss did not complete")
		}
		saved, err := f.store.GetFile(t.Context(), preflightOwner, got.ID)
		if err != nil || saved == nil {
			t.Fatal("stock clean row missing")
		}
		for _, row := range []*store.File{got, saved} {
			if row.Verdict != store.VerdictClean || row.Signature != "" || !row.Servable(f.now) ||
				!row.ExpiresAt.Equal(f.requested) || row.Size != int64(len(preflightMiss)) {
				t.Fatal("stock clean verdict, TTL, size or servable check failed")
			}
		}
		f.rows(t, 1)
		f.body(t, saved.BodyURI, preflightMiss)
	})
	t.Run("barnacle-incomplete-one-shot", func(t *testing.T) {
		f := newPreflightFixture(t, barnacle)
		got, err := f.service.Receive(t.Context(), f.params(preflightMiss), strings.NewReader(preflightMiss))
		assertPreflightIncomplete(t, err)
		if got != nil {
			t.Fatal("incomplete one-shot returned a file")
		}
		f.rows(t, 0)
		f.noBlobs(t)
	})
	t.Run("barnacle-incomplete-resumable-stock-retry", func(t *testing.T) {
		f := newPreflightFixture(t, barnacle)
		u, err := f.service.CreateResumable(t.Context(), f.params(preflightMiss), "")
		if err != nil || u == nil {
			t.Fatal("create private resumable receipt")
		}
		id := u.ID
		u, err = f.service.AppendResumable(t.Context(), preflightOwner, id, 0, strings.NewReader(preflightMiss), nil, "")
		assertPreflightIncomplete(t, err)
		if u == nil || u.ReceivedBytes != int64(len(preflightMiss)) || u.Servable(f.now) {
			t.Fatal("incomplete resumable lost offset or became servable")
		}
		pending, err := f.service.GetResumable(t.Context(), preflightOwner, id)
		if err != nil || pending == nil || pending.State != store.StatePendingUpload ||
			pending.ReceivedBytes != int64(len(preflightMiss)) || pending.Servable(f.now) ||
			pending.Verdict != "" || pending.Token != "" {
			t.Fatal("incomplete resumable pending row mismatch")
		}
		f.rows(t, 1)
		chunks, err := f.store.ListUploadChunks(t.Context(), id)
		if err != nil || len(chunks) != 1 || chunks[0].Offset != 0 || chunks[0].Size != int64(len(preflightMiss)) {
			t.Fatal("incomplete resumable chunk metadata lost")
		}
		f.body(t, chunks[0].BodyURI, preflightMiss)
		f.body(t, pending.BodyURI, preflightMiss)
		// Retry the same completed offset with the authoritative real scanner.
		// No replacement payload, skipped verdict, or Noop scanner is used.
		f.service.Scanner = stock
		u, err = f.service.AppendResumable(t.Context(), preflightOwner, id, int64(len(preflightMiss)), bytes.NewReader(nil), nil, "")
		if err != nil || u == nil || u.ID != id || u.ReceivedBytes != int64(len(preflightMiss)) ||
			u.Verdict != store.VerdictClean || u.Signature != "" || !u.Servable(f.now) ||
			u.Size != int64(len(preflightMiss)) || !u.ExpiresAt.Equal(f.requested) {
			t.Fatal("authoritative same-offset retry did not complete cleanly")
		}
		saved, err := f.store.GetFile(t.Context(), preflightOwner, id)
		if err != nil || saved == nil || saved.Verdict != store.VerdictClean || !saved.Servable(f.now) ||
			saved.Size != int64(len(preflightMiss)) || saved.Signature != "" {
			t.Fatal("retry row was not persisted clean")
		}
		f.rows(t, 1)
		f.body(t, saved.BodyURI, preflightMiss)
	})
}

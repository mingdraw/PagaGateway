package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func releaseFixture(osName, arch string, data []byte) githubRelease {
	const tag = "v1.12.3"
	ext := ".tar.gz"
	if osName == "windows" {
		ext = ".zip"
	}
	name := "pagagateway_" + tag + "_" + osName + "_" + arch + ext
	return githubRelease{Tag: tag, Draft: new(bool), Prerelease: new(bool), Assets: []releaseAsset{{
		Name: name, State: "uploaded", Size: int64(len(data)), URL: releaseBase + tag + "/" + name,
		Digest: fmt.Sprintf("sha256:%x", sha256.Sum256(data)),
	}}}
}

type releaseTransport func(*http.Request) (*http.Response, error)

func (f releaseTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func releaseClient(t *testing.T, r githubRelease, data []byte) *http.Client {
	t.Helper()
	client := updateClient()
	client.Transport = releaseTransport(func(req *http.Request) (*http.Response, error) {
		var body []byte
		switch req.URL.String() {
		case releaseAPI:
			if req.Method != http.MethodGet || req.Header.Get("User-Agent") == "" {
				t.Fatalf("unexpected release request: %v", req)
			}
			body, _ = json.Marshal(r)
		case r.Assets[0].URL:
			if data == nil {
				t.Fatal("unexpected package download")
			}
			body = data
		default:
			t.Fatalf("unexpected request %s", req.URL)
		}
		return &http.Response{StatusCode: 200, ContentLength: -1, Body: io.NopCloser(bytes.NewReader(body))}, nil
	})
	return client
}

func TestUpdateReleaseValidation(t *testing.T) {
	for _, osName := range []string{"linux", "darwin", "windows"} {
		for _, arch := range []string{"amd64", "arm64"} {
			r := releaseFixture(osName, arch, []byte("archive"))
			if _, err := r.packageFor(osName, arch); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, tag := range []string{"v1.2", "v01.2.3", "1.2.3", "v1.2.3-rc1", "v1.2.3+build", "v1.2.3/../x", "v18446744073709551616.0.0"} {
		r := releaseFixture("linux", "amd64", nil)
		r.Tag = tag
		if _, err := r.stableVersion(); err == nil {
			t.Fatalf("accepted %s", tag)
		}
	}
	for _, mutate := range []func(*githubRelease){
		func(r *githubRelease) { *r.Draft = true },
		func(r *githubRelease) { *r.Prerelease = true },
		func(r *githubRelease) { r.Draft = nil },
		func(r *githubRelease) { r.Assets = append(r.Assets, r.Assets[0]) },
		func(r *githubRelease) { r.Assets[0].Name = "other.tar.gz" },
		func(r *githubRelease) { r.Assets[0].State = "open" },
		func(r *githubRelease) { r.Assets[0].URL = "https://example.org/pkg" },
		func(r *githubRelease) { r.Assets[0].Size = maxArchive + 1 },
		func(r *githubRelease) { r.Assets[0].Size = 0 },
		func(r *githubRelease) { r.Assets[0].Digest = "sha256:" + strings.Repeat("z", 64) },
		func(r *githubRelease) { r.Assets[0].Digest = "" },
	} {
		r := releaseFixture("linux", "amd64", []byte{1})
		mutate(&r)
		if _, err := r.stableVersion(); err == nil {
			if _, err := r.packageFor("linux", "amd64"); err == nil {
				t.Fatalf("accepted invalid release %+v", r)
			}
		}
	}
	for _, address := range []string{"http://github.com/file", "https://untrusted.example/a", "https://user@github.com/a"} {
		req, _ := http.NewRequest("GET", address, nil)
		if updateClient().CheckRedirect(req, nil) == nil {
			t.Fatalf("unsafe redirect to %s", address)
		}
	}
}

func TestCheckAndNoDowngrade(t *testing.T) {
	path := filepath.Join(t.TempDir(), "binary")
	if err := os.WriteFile(path, []byte("installed"), 0755); err != nil {
		t.Fatal(err)
	}
	r := releaseFixture(runtime.GOOS, runtime.GOARCH, []byte{1})
	for _, tc := range []struct {
		current string
		check   bool
		want    string
	}{
		{"v1.9.90", true, "有新版本"},
		{"1.12.3-rc.2", true, "有新版本"},
		{"dev", true, "开发构建"},
		{"v1.12.3", false, "无需更新"},
		{"1.12.3+local", false, "无需更新"},
		{"v2.0.0", false, "无需更新"},
	} {
		var out bytes.Buffer
		err := updateProgram(context.Background(), releaseClient(t, r, nil), path, tc.current, tc.check, &out)
		if err != nil || !strings.Contains(out.String(), tc.want) {
			t.Errorf("%s: %v %s", tc.current, err, out.String())
		}
	}
	if err := updateProgram(context.Background(), releaseClient(t, r, nil), path, "dev", false, io.Discard); err == nil {
		t.Error("unversioned build should not be overwritten")
	}
}

func fixtureArchive(t *testing.T, windows bool, data []byte, names ...string) []byte {
	t.Helper()
	var b bytes.Buffer
	if windows {
		z := zip.NewWriter(&b)
		for _, name := range names {
			f, err := z.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Store})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.Write(data); err != nil {
				t.Fatal(err)
			}
		}
		if err := z.Close(); err != nil {
			t.Fatal(err)
		}
	} else {
		gz, _ := gzip.NewWriterLevel(&b, gzip.BestSpeed)
		w := tar.NewWriter(gz)
		for _, name := range names {
			if err := w.WriteHeader(&tar.Header{Name: name, Size: int64(len(data)), Mode: 0755}); err != nil {
				t.Fatal(err)
			}
			if _, err := w.Write(data); err != nil {
				t.Fatal(err)
			}
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		if err := gz.Close(); err != nil {
			t.Fatal(err)
		}
	}
	return b.Bytes()
}

func TestUpdateExtractOnlyExpectedProgram(t *testing.T) {
	for _, windows := range []bool{false, true} {
		want, ext := "pkg/pagagateway", ".tar.gz"
		if windows {
			want += ".exe"
			ext = ".zip"
		}
		for _, names := range [][]string{{want, "pkg/README.md"}, {"../" + want}, {want, want}, {"not-the-program"}} {
			f, err := os.CreateTemp(t.TempDir(), "archive")
			if err != nil {
				t.Fatal(err)
			}
			data := fixtureArchive(t, windows, []byte("binary"), names...)
			if _, err := f.Write(data); err != nil {
				t.Fatal(err)
			}
			var out bytes.Buffer
			err = extractProgram(f, releaseAsset{Name: "pkg" + ext, Size: int64(len(data))}, &out)
			f.Close()
			if len(names) == 2 && names[0] == want && names[1] != want {
				if err != nil || out.String() != "binary" {
					t.Fatalf("valid %s: %v", ext, err)
				}
			} else if err == nil {
				t.Errorf("accepted %v", names)
			}
		}
	}
}

func TestUpdateRejectsBadDownloads(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "pagagateway")
	if err := os.WriteFile(path, []byte("original"), 0751); err != nil {
		t.Fatal(err)
	}
	r := releaseFixture(runtime.GOOS, runtime.GOARCH, []byte("invalid archive"))
	for _, body := range []string{"invalid archive", "invalid archivE", "short", "invalid archive trailing"} {
		err := updateProgram(context.Background(), releaseClient(t, r, []byte(body)), path, "v0.1.0", false, io.Discard)
		if err == nil {
			t.Fatalf("installed bad download: %s", body)
		}
		if b, _ := os.ReadFile(path); string(b) != "original" {
			t.Fatal("modified existing binary")
		}
		if files, _ := os.ReadDir(dir); len(files) != 1 {
			t.Errorf("left files: %v", files)
		}
	}
}

func TestUpdateActivationFailures(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "pagagateway.exe")
	missing := filepath.Join(dir, "new.exe")
	if err := os.WriteFile(path, []byte("original"), 0751); err != nil {
		t.Fatal(err)
	}
	if err := replaceWindows(path, missing, io.Discard); err == nil {
		t.Fatal("missing candidate accepted")
	}
	if b, _ := os.ReadFile(path); string(b) != "original" {
		t.Fatal("rollback lost the original")
	}
	old, err := installedProgramInfo(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path, filepath.Join(dir, "old")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("replaced"), 0751); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(missing, []byte("candidate"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := replaceProgram(path, missing, old, io.Discard); err == nil {
		t.Fatal("overwrote concurrent update")
	}
	if b, _ := os.ReadFile(path); string(b) != "replaced" {
		t.Fatal("lost concurrent update")
	}
}

// Run the activation step inside a private copy rather than simulating a
// Windows executable lock with an ordinary open file.
func TestUpdateRunningImage(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	const marker = "PAGAGATEWAY_TEST_IMAGE"
	if path := os.Getenv(marker); path != "" {
		original, err := installedProgramInfo(self)
		if err != nil || filepath.Base(self) != "running-test.exe" {
			t.Fatal("expected a disposable copy of the test executable")
		}
		copyInfo, err := os.Stat(path)
		if err != nil || !os.SameFile(original, copyInfo) {
			t.Fatal("test image mismatch")
		}
		if err := replaceProgram(path, filepath.Join(filepath.Dir(path), "candidate.exe"), original, io.Discard); err != nil {
			t.Fatal(err)
		}
		return
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "running-test.exe")
	image, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, image, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "candidate.exe"), []byte("new"), 0755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(path, "-test.run=^TestUpdateRunningImage$")
	cmd.Env = append(os.Environ(), marker+"="+path)
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, b)
	}
	if b, _ := os.ReadFile(path); string(b) != "new" {
		t.Fatal("running executable was not replaced")
	}
}

func TestUpdateEndToEnd(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "网关 with spaces")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	name := "pagagateway"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	path := filepath.Join(dir, name)
	fixture := filepath.Join(t.TempDir(), name)
	cmd := exec.Command("go", "build", "-ldflags", "-s -w -X main.version=v1.12.3", "-o", fixture, ".")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, b)
	}
	data, err := os.ReadFile(fixture)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("old"), 0751); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(dir, "server.json")
	if err := os.WriteFile(config, []byte("keep me"), 0600); err != nil {
		t.Fatal(err)
	}
	member := "pagagateway_v1.12.3_" + runtime.GOOS + "_" + runtime.GOARCH + "/" + name
	archive := fixtureArchive(t, runtime.GOOS == "windows", data, member)
	valid := releaseFixture(runtime.GOOS, runtime.GOARCH, archive)
	badDigest := releaseFixture(runtime.GOOS, runtime.GOARCH, archive)
	badDigest.Assets[0].Digest = "sha256:" + strings.Repeat("0", 64)
	broken := fixtureArchive(t, runtime.GOOS == "windows", []byte("not executable"), member)
	for _, tc := range []struct {
		release githubRelease
		body    []byte
		want    string
	}{
		{badDigest, archive, "SHA-256"},
		{releaseFixture(runtime.GOOS, runtime.GOARCH, broken), broken, "版本"},
	} {
		err = updateProgram(context.Background(), releaseClient(t, tc.release, tc.body), path, "v1.9.9", false, io.Discard)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("expected %s rejection, got %v", tc.want, err)
		}
		if b, _ := os.ReadFile(path); string(b) != "old" {
			t.Fatal("lost original")
		}
	}
	if err := updateProgram(context.Background(), releaseClient(t, valid, archive), path, "v1.9.9", false, io.Discard); err != nil {
		t.Fatal(err)
	}
	if b, err := exec.Command(path, "version").Output(); err != nil || strings.TrimSpace(string(b)) != "v1.12.3" {
		t.Fatalf("installed version: %s %v", b, err)
	}
	if b, _ := os.ReadFile(config); string(b) != "keep me" {
		t.Fatal("configuration changed")
	}
	if files, _ := os.ReadDir(dir); len(files) != 2 {
		t.Fatalf("left files: %v", files)
	}
}

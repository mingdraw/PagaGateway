package main

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
)

const (
	releaseAPI  = "https://api.github.com/repos/mingdraw/PagaGateway/releases/latest"
	releaseBase = "https://github.com/mingdraw/PagaGateway/releases/download/"
	maxArchive  = 128 << 20
	maxProgram  = 256 << 20
)

// Compare numeric components, ignoring build metadata. The only remote
// versions we install are stable releases tagged vMAJOR.MINOR.PATCH.
var localVersion = regexp.MustCompile(`^v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$`)

func parseVersion(s string) ([4]uint64, error) {
	var v [4]uint64
	parts := localVersion.FindStringSubmatch(s)
	if parts == nil {
		return v, errors.New("invalid version")
	}
	for i := range 3 {
		n, err := strconv.ParseUint(parts[i+1], 10, 64)
		if err != nil {
			return v, errors.New("invalid version")
		}
		v[i] = n
	}
	if parts[4] == "" {
		v[3] = 1 // A stable release supersedes its prereleases.
	}
	return v, nil
}

type githubRelease struct {
	Tag        string         `json:"tag_name"`
	Draft      *bool          `json:"draft"`
	Prerelease *bool          `json:"prerelease"`
	Assets     []releaseAsset `json:"assets"`
}

type releaseAsset struct {
	Name   string `json:"name"`
	State  string `json:"state"`
	URL    string `json:"browser_download_url"`
	Size   int64  `json:"size"`
	Digest string `json:"digest"`
}

func (r githubRelease) stableVersion() ([4]uint64, error) {
	latest, err := parseVersion(r.Tag)
	if err != nil || !strings.HasPrefix(r.Tag, "v") || strings.ContainsAny(r.Tag, "-+") ||
		r.Draft == nil || *r.Draft || r.Prerelease == nil || *r.Prerelease {
		return [4]uint64{}, errors.New("GitHub 未返回有效的稳定版本")
	}
	return latest, nil
}

func (r githubRelease) packageFor(platform, arch string) (releaseAsset, error) {
	if (arch != "amd64" && arch != "arm64") ||
		(platform != "linux" && platform != "darwin" && platform != "windows") {
		return releaseAsset{}, fmt.Errorf("不支持自动更新的平台 %s/%s", platform, arch)
	}
	ext := ".tar.gz"
	if platform == "windows" {
		ext = ".zip"
	}
	name := "pagagateway_" + r.Tag + "_" + platform + "_" + arch + ext
	var found releaseAsset
	for _, a := range r.Assets {
		if a.Name != name {
			continue
		}
		if found.Name != "" {
			return releaseAsset{}, errors.New("GitHub 发布包重复")
		}
		hash, ok := strings.CutPrefix(a.Digest, "sha256:")
		_, err := hex.DecodeString(hash)
		if a.State != "uploaded" || a.URL != releaseBase+r.Tag+"/"+name ||
			a.Size <= 0 || a.Size > maxArchive || !ok || len(hash) != 64 || err != nil {
			return releaseAsset{}, errors.New("GitHub 发布包的地址、大小或 SHA-256 信息无效")
		}
		found = a
	}
	if found.Name == "" {
		return releaseAsset{}, fmt.Errorf("GitHub Release 缺少本机安装包 %s", name)
	}
	return found, nil
}

// The archive name determines the one allowed entry. Never use a member's
// name as a local path or unpack any bundled configuration or documentation.
func extractProgram(archive *os.File, asset releaseAsset, dst io.Writer) error {
	if strings.HasSuffix(asset.Name, ".zip") {
		z, err := zip.NewReader(archive, asset.Size)
		if err != nil {
			return err
		}
		want := strings.TrimSuffix(asset.Name, ".zip") + "/pagagateway.exe"
		var program *zip.File
		for _, f := range z.File {
			if f.Name == want {
				if program != nil || !f.Mode().IsRegular() || f.UncompressedSize64 > maxProgram {
					return errors.New("无效或重复的 Windows 程序")
				}
				program = f
			}
		}
		if program == nil {
			return errors.New("压缩包内未找到 pagagateway.exe")
		}
		reader, err := program.Open()
		if err != nil {
			return err
		}
		defer reader.Close()
		return copyProgram(dst, reader, int64(program.UncompressedSize64))
	}

	if _, err := archive.Seek(0, io.SeekStart); err != nil {
		return err
	}
	gz, err := gzip.NewReader(archive)
	if err != nil {
		return err
	}
	defer gz.Close()
	data := &io.LimitedReader{R: gz, N: 2 * maxProgram}
	tr := tar.NewReader(data)
	want := strings.TrimSuffix(asset.Name, ".tar.gz") + "/pagagateway"
	found := false
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if h.Name == want {
			if found || h.Typeflag != tar.TypeReg {
				return errors.New("压缩包内程序重复或不是普通文件")
			}
			if err := copyProgram(dst, tr, h.Size); err != nil {
				return err
			}
			found = true
		}
	}
	// Read the gzip trailer (including CRC) and bound even ignored members.
	if _, err := io.Copy(io.Discard, data); err != nil {
		return err
	}
	if !found || data.N == 0 {
		return errors.New("压缩包过大或缺少 pagagateway")
	}
	return nil
}

func copyProgram(dst io.Writer, src io.Reader, expected int64) error {
	if expected <= 0 || expected > maxProgram {
		return errors.New("压缩包内程序大小无效")
	}
	n, err := io.Copy(dst, io.LimitReader(src, expected+1))
	if err != nil {
		return err
	}
	if n != expected {
		return errors.New("压缩包内程序长度不符")
	}
	return nil
}

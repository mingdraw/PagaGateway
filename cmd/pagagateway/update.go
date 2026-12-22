package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"
)

func update(args []string) error {
	if len(args) == 1 && isHelp(args[0]) {
		return writeHelp(os.Stdout, "update")
	}
	if len(args) > 1 || len(args) == 1 && args[0] != "--check" && args[0] != "-check" {
		return errors.New("用法: pagagateway update [--check]")
	}
	path, err := os.Executable()
	if err != nil {
		return err
	}
	path, err = filepath.EvalSymlinks(path)
	if err != nil {
		return err
	}
	return updateProgram(context.Background(), updateClient(), path, version, len(args) == 1, os.Stdout)
}

func updateClient() *http.Client {
	return &http.Client{
		Timeout: 3 * time.Minute,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			host := req.URL.Host
			if len(via) > 5 || req.URL.Scheme != "https" || req.URL.User != nil ||
				(host != "github.com" && host != "release-assets.githubusercontent.com" && host != "objects.githubusercontent.com") {
				return errors.New("GitHub 下载重定向无效")
			}
			return nil
		},
	}
}

func requestGitHub(ctx context.Context, c *http.Client, address string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "PagaGateway-Updater")
	req.Header.Set("Accept-Encoding", "identity")
	if address == releaseAPI {
		req.Header.Set("Accept", "application/vnd.github+json")
	}
	resp, err := c.Do(req)
	if err != nil {
		// Redirect URLs may contain temporary GitHub download credentials.
		var u *url.Error
		if errors.As(err, &u) {
			err = u.Err
		}
		return nil, fmt.Errorf("无法连接 GitHub: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("GitHub 请求失败 (HTTP %d)", resp.StatusCode)
	}
	return resp, nil
}

func latestRelease(ctx context.Context, c *http.Client) (githubRelease, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	var release githubRelease
	resp, err := requestGitHub(ctx, c, releaseAPI)
	if err != nil {
		return release, err
	}
	defer resp.Body.Close()
	const limit = 1 << 20
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || len(b) > limit || json.Unmarshal(b, &release) != nil {
		return release, errors.New("无法读取 GitHub Release 信息")
	}
	return release, nil
}

// Windows may defer looking up a path's file ID until os.SameFile is
// called. Capture it from the open file before a concurrent replacement.
func installedProgramInfo(path string) (os.FileInfo, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return f.Stat()
}

func updateProgram(ctx context.Context, c *http.Client, path, current string, check bool, out io.Writer) error {
	original, err := installedProgramInfo(path)
	if err != nil {
		return err
	}
	r, err := latestRelease(ctx, c)
	if err != nil {
		return err
	}
	latest, err := r.stableVersion()
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "PagaGateway 当前版本 %s，最新稳定版 %s\n", current, r.Tag)
	if current == "dev" && check {
		fmt.Fprintln(out, "开发构建没有可比较的版本号，仅显示最新稳定版。")
		return nil
	}
	old, err := parseVersion(current)
	if err != nil {
		return errors.New("无法比较本机版本，请使用带版本号的构建")
	}
	if slices.Compare(latest[:], old[:]) <= 0 {
		fmt.Fprintln(out, "无需更新。")
		return nil
	}
	asset, err := r.packageFor(runtime.GOOS, runtime.GOARCH)
	if err != nil {
		return err
	}
	if check {
		fmt.Fprintln(out, "有新版本，运行 pagagateway update 安装。")
		return nil
	}
	dir, err := os.MkdirTemp(filepath.Dir(path), ".pagagateway-update-")
	if err != nil {
		return fmt.Errorf("无法创建更新目录，请检查安装目录写权限: %w", err)
	}
	defer os.Remove(dir) // Never recursively remove an unrecovered Windows backup.
	file, err := os.CreateTemp(dir, "archive-")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	defer file.Close()
	fmt.Fprintf(out, "正在下载 %s (%d 字节)…\n", asset.Name, asset.Size)
	if err := download(ctx, c, asset, file); err != nil {
		return err
	}
	program := filepath.Join(dir, "pagagateway")
	if runtime.GOOS == "windows" {
		program += ".exe"
	}
	defer os.Remove(program)
	if err := stageProgram(ctx, file, asset, program, r.Tag, original.Mode()); err != nil {
		return err
	}
	if err := replaceProgram(path, program, original, out); err != nil {
		return err
	}
	fmt.Fprintf(out, "已更新至 %s。正在运行的 Server 和 Client 请在合适时重启以使用新版。\n", r.Tag)
	return nil
}

func download(ctx context.Context, c *http.Client, asset releaseAsset, dest io.Writer) error {
	resp, err := requestGitHub(ctx, c, asset.URL)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.ContentLength >= 0 && resp.ContentLength != asset.Size {
		return errors.New("下载大小与 GitHub 发布信息不一致")
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(dest, h), io.LimitReader(resp.Body, asset.Size+1))
	if err != nil {
		return fmt.Errorf("下载失败: %w", err)
	}
	if n != asset.Size || !strings.EqualFold(asset.Digest, fmt.Sprintf("sha256:%x", h.Sum(nil))) {
		return errors.New("发布包大小或 SHA-256 校验失败，未安装")
	}
	return nil
}

func stageProgram(ctx context.Context, archive *os.File, asset releaseAsset, path, tag string, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	err = extractProgram(archive, asset, f)
	if err == nil {
		err = f.Chmod(mode.Perm())
	}
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return fmt.Errorf("无法准备新程序: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "version")
	cmd.Dir = filepath.Dir(path)
	output, err := cmd.Output()
	if err != nil || strings.TrimSpace(string(output)) != tag {
		return errors.New("新程序无法启动或版本与发布标签不符，未安装")
	}
	return nil
}

func replaceProgram(path, program string, original os.FileInfo, out io.Writer) error {
	lock := path + ".update.lock"
	if err := os.Mkdir(lock, 0700); err != nil {
		return fmt.Errorf("无法锁定程序，请检查是否正在更新: %w", err)
	}
	defer os.Remove(lock)
	if info, err := os.Lstat(path); err != nil || !os.SameFile(original, info) {
		return errors.New("更新期间程序已被替换，请重新检查版本")
	}
	if runtime.GOOS != "windows" {
		// Staging on the same filesystem makes activation a single rename.
		return os.Rename(program, path)
	}
	return replaceWindows(path, program, out)
}

func replaceWindows(path, program string, out io.Writer) error {
	// Windows allows renaming a running image but can deny overwriting it.
	backup := filepath.Join(filepath.Dir(program), "previous.exe")
	if err := os.Rename(path, backup); err != nil {
		return fmt.Errorf("无法移动原程序，请停止正在使用它的实例再试: %w", err)
	}
	if err := os.Rename(program, path); err != nil {
		if restoreErr := os.Rename(backup, path); restoreErr != nil {
			return fmt.Errorf("替换失败，原程序保留在 %s: %w", backup, errors.Join(err, restoreErr))
		}
		return fmt.Errorf("替换失败，已恢复原程序: %w", err)
	}
	if err := os.Remove(backup); err != nil {
		fmt.Fprintf(out, "Windows 仍在使用旧程序，相关进程退出后可删除 %s\n", backup)
	}
	return nil
}

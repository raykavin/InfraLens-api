package sshclient

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	vo "github.com/raykavin/infra-lens/internal/domain/valueobject"
	"github.com/raykavin/infra-lens/internal/port"
)

const maxAuthorizedKeys = 1 << 20

var _ port.KeyInstaller = (*Client)(nil)

// sshFxPermissionDenied is SSH_FX_PERMISSION_DENIED.
const sshFxPermissionDenied = 3

// InstallKey adds publicKey to ~/.ssh/authorized_keys through SFTP, so no
// shell command is built from user data. Existing lines are preserved,
// the key is not duplicated, ~/.ssh gets 0700 and the file 0600, and the
// file is replaced atomically. Nothing in the global sshd configuration is
// touched.
func (c *Client) InstallKey(ctx context.Context, t port.SSHTarget, access port.SSHAuth, publicKey string) (bool, error) {
	want, err := parsePublicKey(publicKey)
	if err != nil {
		return false, err
	}
	return c.editAuthorizedKeys(ctx, t, access, func(content []byte) ([]byte, bool) {
		if hasKey(content, want) {
			return content, false
		}
		if len(content) > 0 && !bytes.HasSuffix(content, []byte("\n")) {
			content = append(content, '\n')
		}
		return append(content, []byte(strings.TrimSpace(publicKey)+"\n")...), true
	})
}

// RemoveKey removes every line authorizing publicKey, keeping the others.
func (c *Client) RemoveKey(ctx context.Context, t port.SSHTarget, access port.SSHAuth, publicKey string) (bool, error) {
	want, err := parsePublicKey(publicKey)
	if err != nil {
		return false, err
	}
	return c.editAuthorizedKeys(ctx, t, access, func(content []byte) ([]byte, bool) {
		var out bytes.Buffer
		removed := false
		sc := bufio.NewScanner(bytes.NewReader(content))
		sc.Buffer(make([]byte, 64*1024), maxAuthorizedKeys)
		for sc.Scan() {
			if lineHasKey(sc.Bytes(), want) {
				removed = true
				continue
			}
			out.Write(sc.Bytes())
			out.WriteByte('\n')
		}
		return out.Bytes(), removed
	})
}

// Verify opens a fresh connection with auth and runs a no-op command.
func (c *Client) Verify(ctx context.Context, t port.SSHTarget, auth port.SSHAuth) error {
	cl, err := c.dial(ctx, t, auth)
	if err != nil {
		return err
	}
	defer func() { _ = cl.Close() }() // verification already concluded
	_, err = c.run(ctx, cl, "true", 1024)
	return err
}

// editAuthorizedKeys reads the file, applies edit and writes it back only
// when edit reports a change.
func (c *Client) editAuthorizedKeys(ctx context.Context, t port.SSHTarget, access port.SSHAuth,
	edit func([]byte) ([]byte, bool)) (bool, error) {
	cl, err := c.dial(ctx, t, access)
	if err != nil {
		return false, err
	}
	defer func() { _ = cl.Close() }() // closing after the edit is best effort
	sc, err := sftp.NewClient(cl.Client)
	if err != nil {
		return false, &port.SSHError{
			Category: vo.ErrCommandFailed,
			Err:      fmt.Errorf("sftp subsystem unavailable: %w", err),
		}
	}
	defer func() { _ = sc.Close() }() // see above

	home, err := sc.Getwd()
	if err != nil {
		return false, sftpErr(err)
	}
	dir := path.Join(home, ".ssh")
	if err := ensureDir(sc, dir); err != nil {
		return false, err
	}
	file := path.Join(dir, "authorized_keys")
	content, err := readRegular(sc, file)
	if err != nil {
		return false, err
	}
	updated, changed := edit(content)
	if changed {
		if err := writeAtomic(sc, file, updated); err != nil {
			return false, err
		}
	} else if content != nil {
		// Still enforce safe permissions on an existing file.
		if err := sc.Chmod(file, 0o600); err != nil {
			return false, sftpErr(err)
		}
	}
	return changed, nil
}

func ensureDir(sc *sftp.Client, dir string) error {
	fi, err := sc.Lstat(dir)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if err := sc.Mkdir(dir); err != nil {
			return sftpErr(err)
		}
	case err != nil:
		return sftpErr(err)
	case fi.Mode()&fs.ModeSymlink != 0 || !fi.IsDir():
		return fmt.Errorf("%w: ~/.ssh is not a regular directory", port.ErrRemotePermission)
	}
	if err := sc.Chmod(dir, 0o700); err != nil {
		return sftpErr(err)
	}
	return nil
}

// readRegular returns the file content, or nil when it does not exist.
// Symlinks are refused so the edit cannot be redirected elsewhere.
func readRegular(sc *sftp.Client, file string) ([]byte, error) {
	fi, err := sc.Lstat(file)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, sftpErr(err)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: authorized_keys is not a regular file", port.ErrRemotePermission)
	}
	f, err := sc.Open(file)
	if err != nil {
		return nil, sftpErr(err)
	}
	defer func() { _ = f.Close() }() // read-only handle
	b, err := io.ReadAll(io.LimitReader(f, maxAuthorizedKeys+1))
	if err != nil {
		return nil, sftpErr(err)
	}
	if len(b) > maxAuthorizedKeys {
		return nil, fmt.Errorf("%w: authorized_keys is too large", port.ErrRemotePermission)
	}
	return b, nil
}

// writeAtomic writes a temporary file with mode 0600 and renames it over
// the target, so a failure never leaves a truncated authorized_keys.
func writeAtomic(sc *sftp.Client, file string, content []byte) error {
	tmp := file + ".infra-lens.tmp"
	f, err := sc.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
	if err != nil {
		return sftpErr(err)
	}
	cleanup := func() { _ = sc.Remove(tmp) } // best effort on the failure path
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		cleanup()
		return sftpErr(err)
	}
	if _, err := f.Write(content); err != nil {
		_ = f.Close()
		cleanup()
		return sftpErr(err)
	}
	if err := f.Close(); err != nil {
		cleanup()
		return sftpErr(err)
	}
	if err := sc.PosixRename(tmp, file); err != nil {
		cleanup()
		return sftpErr(err)
	}
	return nil
}

func sftpErr(err error) error {
	var st *sftp.StatusError
	if errors.Is(err, fs.ErrPermission) || (errors.As(err, &st) && st.Code == sshFxPermissionDenied) {
		return fmt.Errorf("%w: %w", port.ErrRemotePermission, err)
	}
	return &port.SSHError{
		Category: vo.ErrCommandFailed,
		Err:      err,
	}
}

func parsePublicKey(line string) (ssh.PublicKey, error) {
	k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		return nil, fmt.Errorf("invalid public key: %w", err)
	}
	return k, nil
}

func hasKey(content []byte, want ssh.PublicKey) bool {
	for line := range bytes.SplitSeq(content, []byte("\n")) {
		if lineHasKey(line, want) {
			return true
		}
	}
	return false
}

// lineHasKey compares key material, ignoring options and comments.
func lineHasKey(line []byte, want ssh.PublicKey) bool {
	k, _, _, _, err := ssh.ParseAuthorizedKey(line)
	return err == nil && bytes.Equal(k.Marshal(), want.Marshal())
}

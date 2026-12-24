package common

import (
	"io"
	"os"
	"path/filepath"
)

// CopyFileAtomic streams src to a temporary sibling of dst, closes, and atomically renames it to dst.
func CopyFileAtomic(src, dst, tmpSuffix string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer CloseQuietly(in)

	if tmpSuffix == "" {
		tmpSuffix = ".tmp"
	}
	tmp := dst + tmpSuffix
	out, err := os.Create(tmp)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// ReplaceFileAtomic atomically moves src to dst, falling back to remove+rename and staged copy across filesystems.
func ReplaceFileAtomic(src, dst string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	if err := os.Rename(src, dst); err == nil {
		return nil
	}
	_ = os.Remove(dst)
	if err := os.Rename(src, dst); err == nil {
		return nil
	}
	if err := CopyFileAtomic(src, dst, ".staging"); err != nil {
		return err
	}
	_ = os.Remove(src)
	return nil
}

// WriteFileAtomic writes data to a temporary sibling file with perm and atomically replaces dst.
func WriteFileAtomic(dst string, data []byte, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	tmp := dst + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := ReplaceFileAtomic(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

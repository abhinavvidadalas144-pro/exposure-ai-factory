package store

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
)

const (
	walMagic         = "EXP1"
	walHeaderSize    = 12
	maxWalRecordSize = 128 * 1024 * 1024
)

type WalRecordType string

const (
	WalReset    WalRecordType = "reset"
	WalImport   WalRecordType = "import"
	WalMutation WalRecordType = "mutation"
)

type WalRecord struct {
	Type     WalRecordType   `json:"type"`
	Reset    json.RawMessage `json:"reset,omitempty"`
	Import   json.RawMessage `json:"import,omitempty"`
	Mutation *MutationRecord `json:"mutation,omitempty"`
}

type IdemRecord struct {
	Caller     string          `json:"caller"`
	Key        string          `json:"key"`
	MethodPath string          `json:"method_path"`
	ReqJSON    string          `json:"req_json"`
	Status     int             `json:"status"`
	RespJSON   json.RawMessage `json:"resp_json"`
}

type MutationRecord struct {
	Idem       IdemRecord      `json:"idem"`
	Op         string          `json:"op"` // "none", "token", "release", "advisory", "exploited", "scan", "change", "plan"
	NewDay     *int64          `json:"new_day,omitempty"`
	Data       json.RawMessage `json:"data,omitempty"`
}

type WAL struct {
	dir  string
	path string
	file *os.File
	size int64
}

func OpenWAL(dir string) (*WAL, []WalRecord, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, nil, fmt.Errorf("create data dir: %w", err)
	}
	walPath := filepath.Join(dir, "wal.log")
	f, err := os.OpenFile(walPath, os.O_RDWR|os.O_CREATE, 0o644)
	if err != nil {
		return nil, nil, fmt.Errorf("open wal: %w", err)
	}

	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, fmt.Errorf("stat wal: %w", err)
	}
	fileSize := info.Size()

	var records []WalRecord
	var offset int64
	var hdr [walHeaderSize]byte

	for offset < fileSize {
		_, err := io.ReadFull(f, hdr[:])
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			if errors.Is(err, io.ErrUnexpectedEOF) {
				// Incomplete trailing header from crash; truncate cleanly.
				if truncErr := truncateAndSync(f, offset); truncErr != nil {
					_ = f.Close()
					return nil, nil, truncErr
				}
				fileSize = offset
				break
			}
			_ = f.Close()
			return nil, nil, fmt.Errorf("read wal header at %d: %w", offset, err)
		}

		if string(hdr[0:4]) != walMagic {
			_ = f.Close()
			return nil, nil, fmt.Errorf("corrupt wal magic at offset %d", offset)
		}
		length := binary.BigEndian.Uint32(hdr[4:8])
		expectedCRC := binary.BigEndian.Uint32(hdr[8:12])
		if length == 0 || length > maxWalRecordSize {
			_ = f.Close()
			return nil, nil, fmt.Errorf("invalid wal record length %d at offset %d", length, offset)
		}

		payload := make([]byte, length)
		_, err = io.ReadFull(f, payload)
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				// Incomplete trailing payload from crash; truncate cleanly.
				if truncErr := truncateAndSync(f, offset); truncErr != nil {
					_ = f.Close()
					return nil, nil, truncErr
				}
				fileSize = offset
				break
			}
			_ = f.Close()
			return nil, nil, fmt.Errorf("read wal payload at %d: %w", offset, err)
		}

		frameEnd := offset + walHeaderSize + int64(length)
		if crc32.ChecksumIEEE(payload) != expectedCRC {
			if frameEnd == fileSize {
				// Torn tail frame with bad CRC; truncate cleanly.
				if truncErr := truncateAndSync(f, offset); truncErr != nil {
					_ = f.Close()
					return nil, nil, truncErr
				}
				fileSize = offset
				break
			}
			_ = f.Close()
			return nil, nil, fmt.Errorf("wal CRC mismatch at non-tail offset %d", offset)
		}

		var rec WalRecord
		if err := json.Unmarshal(payload, &rec); err != nil {
			if frameEnd == fileSize {
				if truncErr := truncateAndSync(f, offset); truncErr != nil {
					_ = f.Close()
					return nil, nil, truncErr
				}
				fileSize = offset
				break
			}
			_ = f.Close()
			return nil, nil, fmt.Errorf("corrupt wal JSON at offset %d: %w", offset, err)
		}

		records = append(records, rec)
		offset = frameEnd
	}

	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		_ = f.Close()
		return nil, nil, fmt.Errorf("seek wal end: %w", err)
	}

	return &WAL{
		dir:  dir,
		path: walPath,
		file: f,
		size: offset,
	}, records, nil
}

func truncateAndSync(f *os.File, size int64) error {
	if err := f.Truncate(size); err != nil {
		return fmt.Errorf("truncate wal to %d: %w", size, err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("sync truncated wal: %w", err)
	}
	return nil
}

func encodeFrame(rec WalRecord) ([]byte, error) {
	payload, err := json.Marshal(rec)
	if err != nil {
		return nil, fmt.Errorf("marshal wal record: %w", err)
	}
	if len(payload) > maxWalRecordSize {
		return nil, fmt.Errorf("wal record exceeds max size")
	}
	frame := make([]byte, walHeaderSize+len(payload))
	copy(frame[0:4], walMagic)
	binary.BigEndian.PutUint32(frame[4:8], uint32(len(payload)))
	binary.BigEndian.PutUint32(frame[8:12], crc32.ChecksumIEEE(payload))
	copy(frame[walHeaderSize:], payload)
	return frame, nil
}

func (w *WAL) Append(rec WalRecord) error {
	frame, err := encodeFrame(rec)
	if err != nil {
		return err
	}
	if _, err := w.file.Seek(w.size, io.SeekStart); err != nil {
		return fmt.Errorf("seek wal: %w", err)
	}
	n, err := w.file.Write(frame)
	if err != nil || n != len(frame) {
		_ = w.file.Truncate(w.size)
		_ = w.file.Sync()
		if err != nil {
			return fmt.Errorf("write wal: %w", err)
		}
		return fmt.Errorf("short write to wal: %d != %d", n, len(frame))
	}
	if err := w.file.Sync(); err != nil {
		return fmt.Errorf("fsync wal: %w", err)
	}
	w.size += int64(len(frame))
	return nil
}

func (w *WAL) Replace(rec WalRecord) error {
	frame, err := encodeFrame(rec)
	if err != nil {
		return err
	}
	tmpPath := w.path + ".tmp"
	tmp, err := os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return fmt.Errorf("open temp wal: %w", err)
	}
	if _, err := tmp.Write(frame); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("write temp wal: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("fsync temp wal: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("close temp wal: %w", err)
	}

	if err := os.Rename(tmpPath, w.path); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("rename wal: %w", err)
	}

	// fsync directory entry
	if d, err := os.Open(w.dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}

	// Reopen active WAL file handle
	if w.file != nil {
		_ = w.file.Close()
	}
	f, err := os.OpenFile(w.path, os.O_RDWR|os.O_CREATE, 0o644)
	if err != nil {
		return fmt.Errorf("reopen wal: %w", err)
	}
	if _, err := f.Seek(int64(len(frame)), io.SeekStart); err != nil {
		_ = f.Close()
		return fmt.Errorf("seek replaced wal: %w", err)
	}
	w.file = f
	w.size = int64(len(frame))
	return nil
}

func (w *WAL) Close() error {
	if w.file != nil {
		return w.file.Close()
	}
	return nil
}

#!/usr/bin/python3 -I
"""Read-only incremental Zeek source. The SSH protocol accepts only a cursor."""
import base64
import hashlib
import json
import os
import stat
import sys
import time
from pathlib import Path

SOURCE = Path("/opt/zeek/logs/current/conn.log")
MAX_HEADER = 16_384
MAX_BATCH = 64 * 1024
MAX_LINE = 16_384


def anchor(stream, offset):
    start = max(0, offset - 96)
    stream.seek(start)
    return hashlib.sha256(stream.read(offset - start)).hexdigest()


class Reader:
    def __init__(self, path=SOURCE):
        self.path = path
        self.stream = None
        self.identity = None

    def close(self):
        if self.stream:
            self.stream.close()
            self.stream = None

    def _open(self):
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        self.stream = os.fdopen(os.open(self.path, flags), "rb", buffering=0)
        info = os.fstat(self.stream.fileno())
        if not stat.S_ISREG(info.st_mode):
            self.close()
            raise ValueError("invalid_source")
        self.identity = f"{info.st_dev}:{info.st_ino}"

    def poll(self, cursor):
        if self.stream is None:
            self._open()
        stream = self.stream
        size = os.fstat(stream.fileno()).st_size
        stream.seek(0)
        header = bytearray()
        while len(header) < MAX_HEADER:
            line = stream.readline(MAX_HEADER - len(header))
            if not line.endswith(b"\n"):
                if len(header) + len(line) >= MAX_HEADER:
                    raise ValueError("header_limit")
                self.close()
                return {"status": "waiting_header"}
            if not line.startswith(b"#") or line.startswith(b"#close"):
                raise ValueError("invalid_header")
            header.extend(line)
            if line.startswith(b"#types\t"):
                break
        if not header.startswith(b"#separator \\x09\n") or not line.startswith(b"#types\t"):
            raise ValueError("invalid_header")
        generation = self.identity + ":" + hashlib.sha256(header).hexdigest()
        initial = cursor is None
        changed = not initial and (
            cursor["generation"] != generation or cursor["offset"] > size
            or anchor(stream, cursor["offset"]) != cursor["anchor"]
        )
        offset = size if initial else len(header) if changed else cursor["offset"]
        skip_partial = False
        if initial:
            offset = max(offset, len(header))
            stream.seek(offset - 1)
            skip_partial = stream.read(1) != b"\n"
        elif not changed:
            skip_partial = cursor["skip_partial"]
        stream.seek(offset)
        chunk = stream.read(MAX_BATCH)
        end = chunk.rfind(b"\n") + 1
        if end == 0 and len(chunk) >= MAX_LINE:
            raise ValueError("line_limit")
        complete = chunk[:end]
        data = complete
        if skip_partial and complete:
            data = complete.split(b"\n", 1)[1]
            skip_partial = False
        if any(len(row) > MAX_LINE for row in data.split(b"\n")):
            raise ValueError("line_limit")
        new_offset = offset + end
        next_cursor = {"generation": generation, "offset": new_offset,
                       "anchor": anchor(stream, new_offset), "skip_partial": skip_partial}
        if not end and not initial and not changed:
            # Drain the old open descriptor before switching path. On restart
            # only the current generation can be reopened; flag possible loss.
            try:
                current = self.path.stat()
            except FileNotFoundError:
                self.close()
                return {"status": "source_missing"}
            if (current.st_dev, current.st_ino) != tuple(map(int, self.identity.split(":"))):
                self.close()
                return self.poll(cursor)
        return {
            "status": "ok", "cursor": next_cursor, "generation_changed": changed,
            "observed_ns": time.time_ns(), "start": new_offset - len(data),
            "header": base64.b64encode(header).decode("ascii"),
            "data": base64.b64encode(data).decode("ascii"),
        }


def serve():
    if len(sys.argv) != 1:
        return 64
    reader = Reader()
    try:
        while request := sys.stdin.buffer.readline(2049):
            if len(request) > 2048 or not request.endswith(b"\n"):
                return 2
            try:
                reply = reader.poll(json.loads(request))
            except PermissionError:
                reply = {"status": "permission_denied"}
            except FileNotFoundError:
                reply = {"status": "source_missing"}
            except (OSError, ValueError, KeyError, TypeError):
                reply = {"status": "invalid_source"}
            print(json.dumps(reply, separators=(",", ":")), flush=True)
    finally:
        reader.close()


if __name__ == "__main__":
    sys.exit(serve())

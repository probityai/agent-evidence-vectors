"""Read a file only when it is a regular file, without ever blocking on what it names.

``Path.read_bytes`` opens whatever the name resolves to: a FIFO blocks the open until a
writer appears, and a link to ``/dev/zero`` reads until memory runs out. A reader that
takes its file names from a corpus or a case must neither hang nor exhaust memory on one,
so every read goes through :func:`read_regular`:

1. open read-only, with ``O_NONBLOCK`` and ``O_CLOEXEC`` where the platform has them (a
   FIFO opens at once, with no writer);
2. ``fstat`` the descriptor, and refuse anything but a regular file (links are followed,
   as ``Path.is_file`` follows them);
3. read from that same descriptor, so nothing can be swapped in between the check and the
   read.

A refusal raises :class:`NotRegularFile`, an ``OSError``, so every caller that already
treats an unreadable file as absent or invalid treats a FIFO or a device the same way. The
Go twin is ``readIn`` in corpusreaders/common.go (readin_unix.go).
"""

from __future__ import annotations

import errno
import os
import stat
from pathlib import Path

_FLAGS = (os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
          | getattr(os, "O_BINARY", 0))
_CHUNK = 1 << 20


class NotRegularFile(OSError):
    """The name resolves to something other than a regular file."""


def read_regular(path: str | os.PathLike[str]) -> bytes:
    """The bytes of ``path``, or :class:`OSError` when it is not a readable regular file."""
    fd = os.open(path, _FLAGS)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise NotRegularFile(errno.EINVAL, "not a regular file", str(Path(path)))
        chunks = []
        while chunk := os.read(fd, _CHUNK):
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)

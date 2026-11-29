"""Write copies of an ELF whose section headers lie.  The program runs the same.

usage: tamper.py INPUT OUTPUT {text,dynsym,moved}

  text    .text sh_offset points at decoy bytes (the "dirty ELF" trick)
  dynsym  .dynsym sh_offset points at a table with puts and pause swapped
  moved   as dynsym, but sh_addr moves too, into a loaded segment
"""
import os
import struct
import sys

source, output, mode = sys.argv[1:4]
data = bytearray(open(source, "rb").read())
shoff = struct.unpack_from("<Q", data, 0x28)[0]
entsize, count, strndx = struct.unpack_from("<HHH", data, 0x3A)


def header(i):
    return shoff + i * entsize


def field(i, off, fmt="<Q"):
    return struct.unpack_from(fmt, data, header(i) + off)[0]


def text_at(pos):
    return data[pos:data.index(0, pos)].decode()


def find(name):
    names = field(strndx, 24)
    for i in range(count):
        if text_at(names + field(i, 0, "<I")) == name:
            return i
    sys.exit("no section " + name)


def append(i, blob):
    """Point section i's file offset at a new blob at the end of the file."""
    while len(data) % 16:
        data.append(0)
    struct.pack_into("<Q", data, header(i) + 24, len(data))
    data.extend(blob)


def swapped_dynsym(i):
    off, size = field(i, 24), field(i, 32)
    table = bytearray(data[off:off + size])
    strings = field(field(i, 40, "<I"), 24)
    at = {text_at(strings + struct.unpack_from("<I", table, k)[0]): k
          for k in range(0, size, 24)}
    a, b = at["puts"], at["pause"]
    table[a:a + 4], table[b:b + 4] = table[b:b + 4], table[a:a + 4]
    return table


if mode == "text":
    i = find(".text")
    append(i, b"\x90" * field(i, 32))
elif mode == "dynsym":
    i = find(".dynsym")
    append(i, swapped_dynsym(i))
elif mode == "moved":
    i = find(".dynsym")
    table = swapped_dynsym(i)
    addr, off = field(i, 16), field(i, 24)
    hole = (data.index(b"HOLEHOLE") + 31) & ~7
    data[hole:hole + len(table)] = table
    struct.pack_into("<QQ", data, header(i) + 16, addr + hole - off, hole)
else:
    sys.exit("unknown mode " + mode)

with open(output, "wb") as f:
    f.write(data)
os.chmod(output, 0o755)

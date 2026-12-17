#!/usr/bin/env python3
"""Remove the Activity Wizard password from Packet Tracer .pka files (all versions).

Only the Activity Wizard password is removed. Device passwords (enable secret,
VTY, console, etc.) are left untouched.

See USAGE below for examples.
"""

import re
import struct
import sys
import zlib
from pathlib import Path

from Decipher.pt_crypto import decrypt_pkt, deobf_stage2, uncompress_qt
from Decipher.eax import EAX
from Decipher.twofish import Twofish

BASE_DIR = Path(__file__).resolve().parent
IN_DIR = BASE_DIR / "batch-in"
OUT_DIR = BASE_DIR / "batch-out"

USAGE = """pka_unlock_cli.py - remove the Activity Wizard password from .pka files

USAGE
  python pka_unlock_cli.py FILE.pka
      Single file. Output: FILE.pass.pka in the same folder.

  python pka_unlock_cli.py -batch-file FILE1.pka FILE2.pka FILE3.pka
      Multiple files separated by spaces.

  python pka_unlock_cli.py -batch-file FILE1.pka,FILE2.pka,FILE3.pka
      Same thing, comma-separated (spaces after commas are optional).
      Quoted paths containing spaces work in both forms.

      Output: FILE1.pass.pka, FILE2.pass.pka, FILE3.pass.pka
      (each written next to its source file).

  python pka_unlock_cli.py -batch-dir
      Read all *.pka from ./batch-in and write ./batch-out/NAME.pass.pka
      (both folders are created automatically if missing).

  python pka_unlock_cli.py -h | --help
      Show this help.

EXAMPLES
  python pka_unlock_cli.py lab.pka
  python pka_unlock_cli.py -batch-file lab1.pka lab2.pka lab3.pka
  python pka_unlock_cli.py -batch-file lab1.pka,lab2.pka,lab3.pka
  python pka_unlock_cli.py -batch-file "my lab1.pka","my lab2.pka"
  python pka_unlock_cli.py -batch-dir

EXAMPLE -batch-dir LAYOUT
  batch-in\\lab1.pka          ->  batch-out\\lab1.pass.pka
  batch-in\\lab2.pka          ->  batch-out\\lab2.pass.pka
  batch-in\\sub\\lab3.pka     (ignored; only files directly in batch-in)

NOTES
  - Supported formats: Packet Tracer 4.x through 9.x (legacy and modern containers).
  - Only the Activity Wizard password is removed, never device passwords.
  - Source files are never overwritten.
"""


# ── Container ────────────────────────────────────────────────────────────────

def _compress_qt(data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + zlib.compress(data)


def _obf_stage1(data: bytes) -> bytes:
    """Inverse dari deobf_stage1 pada Decipher/pt_crypto.py."""
    length = len(data)
    out = bytearray(length)
    for i in range(length):
        out[length - 1 - i] = data[i] ^ ((length - i * length) & 0xFF)
    return bytes(out)


def decode_container(raw: bytes):
    """Kembalikan (xml_bytes, 'modern'|'legacy'). Deteksi berbasis verifier."""
    try:
        xml = decrypt_pkt(raw)  # PT 5.3.3 - 9.x : Twofish-EAX
        if b"PACKETTRACER" in xml[:4096].upper():
            return xml, "modern"
    except Exception:
        pass

    try:
        xml = uncompress_qt(deobf_stage2(raw))  # PT 4.1 - 5.3.2
        if b"PACKETTRACER" in xml[:4096].upper():
            return xml, "legacy"
    except Exception:
        pass

    raise RuntimeError("unrecognized Packet Tracer .pka file")


def encode_container(xml: bytes, fmt: str) -> bytes:
    qcompressed = _compress_qt(xml)
    if fmt == "legacy":
        return deobf_stage2(qcompressed)
    eax = EAX(Twofish(bytes([137]) * 16).encrypt)
    ciphertext, tag = eax.encrypt(nonce=bytes([16]) * 16, plaintext=deobf_stage2(qcompressed))
    return _obf_stage1(ciphertext + tag)


# ── Password Activity Wizard ────────────────────────────────────────────────

def _blank_tag_attrs(xml, tag, names):
    """Kosongkan atribut tertentu pada tag pembuka <tag ...>. Case-insensitive."""
    tag_re = re.compile(r'<' + tag + r'\b[^>]*>', re.IGNORECASE)
    attr_re = re.compile(
        r'\b(' + '|'.join(re.escape(n) for n in names) + r')\s*=\s*"[^"]+"',
        re.IGNORECASE,
    )
    hits = 0

    def blank_attr(match):
        nonlocal hits
        hits += 1
        return match.group(1) + '=""'

    def blank_tag(match):
        return attr_re.sub(blank_attr, match.group(0))

    return tag_re.sub(blank_tag, xml), hits


def _clear_elements(xml, block_tag, names):
    """Kosongkan isi elemen tertentu, hanya di dalam blok <block_tag>...</block_tag>."""
    block_re = re.compile(
        r'<' + block_tag + r'\b[^>]*>.*?</' + block_tag + r'\s*>',
        re.IGNORECASE | re.DOTALL,
    )
    hits = 0

    def clear_block(block_match):
        nonlocal hits
        block = block_match.group(0)
        for name in names:
            elem_re = re.compile(
                r'(<' + name + r'\b[^>]*>)([^<]*)(</' + name + r'\s*>)',
                re.IGNORECASE,
            )
            block, count = elem_re.subn(lambda m: m.group(1) + m.group(3), block)
            hits += count
        return block

    return block_re.sub(clear_block, xml), hits


def strip_activity_wizard_password(xml: str):
    """Kosongkan field password Activity Wizard saja. Kembalikan (xml, jumlah_field)."""
    total = 0

    # PT 7/8/9 : <ACTIVITY PASS="..." VALUE="...">
    # PT 4/5   : <activity pass="..."> (case-insensitive, jadi keduanya tertutup)
    xml, count = _blank_tag_attrs(xml, "activity", ("PASS", "VALUE"))
    total += count

    # Nama field warisan dari tool lain / versi lama.
    for attr in ("activityPassword", "wizardPassword", "activityPass"):
        xml, count = re.subn(
            r'\b' + attr + r'\s*=\s*"[^"]+"', attr + '=""', xml, flags=re.IGNORECASE
        )
        total += count

    # Password level file di dalam <OPTIONS>, dan field lama di dalam <ACTIVITY>.
    xml, count = _clear_elements(xml, "OPTIONS", ("PASS", "PASSWORD"))
    total += count
    xml, count = _clear_elements(xml, "ACTIVITY", ("PASS", "PASSWORD", "ACTIVITY_PASSWORD"))
    total += count

    return xml, total


# ── File handling ───────────────────────────────────────────────────────────

def output_path_for(path: Path, out_dir: Path | None = None) -> Path:
    target_dir = out_dir if out_dir is not None else path.parent
    return target_dir / (path.stem + ".pass" + path.suffix)


def process_file(path: Path, out_dir: Path | None = None) -> bool:
    if not path.is_file():
        print(f"[SKIP] {path} : file not found")
        return False

    try:
        raw = path.read_bytes()
        xml_bytes, fmt = decode_container(raw)
        text = xml_bytes.decode("latin-1")
        patched, count = strip_activity_wizard_password(text)
        result = encode_container(patched.encode("latin-1"), fmt)
    except Exception as exc:
        print(f"[FAIL] {path.name} : {exc}")
        return False

    destination = output_path_for(path, out_dir)
    try:
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(result)
    except Exception as exc:
        print(f"[FAIL] {path.name} : could not write {destination} ({exc})")
        return False

    print(f"[OK] {path.name} -> {destination.name} "
          f"({fmt}, {count} password field(s) cleared)")
    return True


def main(argv=None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)

    if not args:
        print(USAGE)
        return 1
    if args[0] in ("-h", "--help", "help"):
        print(USAGE)
        return 0

    mode = args[0]
    if mode == "-batch-file":
        raw_files = []
        for item in args[1:]:
            # Keep a literal filename with a comma if that file actually exists.
            if Path(item).is_file() or "," not in item:
                raw_files.append(item)
            else:
                raw_files.extend(part.strip() for part in item.split(",") if part.strip())
        files = [Path(p) for p in raw_files]
        if not files:
            print("[ERROR] -batch-file needs at least one .pka file\n")
            print(USAGE)
            return 1
        out_dir = None
    elif mode == "-batch-dir":
        if len(args) != 1:
            print("[ERROR] -batch-dir takes no other arguments\n")
            print(USAGE)
            return 1
        IN_DIR.mkdir(parents=True, exist_ok=True)
        OUT_DIR.mkdir(parents=True, exist_ok=True)
        files = sorted(IN_DIR.glob("*.pka"))
        if not files:
            print(f"[INFO] No .pka files found in {IN_DIR}")
            print("[INFO] Put your .pka files there and run again.")
            return 0
        out_dir = OUT_DIR
        print(f"[INFO] Input : {IN_DIR}")
        print(f"[INFO] Output: {OUT_DIR}")
    elif mode.startswith("-"):
        print(f"[ERROR] Unknown option: {mode}\n")
        print(USAGE)
        return 1
    else:
        if len(args) > 1:
            print("[ERROR] Single-file mode takes exactly one argument.")
            print("        Use -batch-file for multiple files.\n")
            print(USAGE)
            return 1
        files = [Path(mode)]
        out_dir = None

    results = [process_file(path, out_dir) for path in files]
    ok = sum(results)
    print(f"\nDone: {ok}/{len(results)} file(s) processed successfully.")
    return 0 if ok == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())

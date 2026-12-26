"""GDB pretty-printers for Isurus C99 runtime types.

Usage inside GDB:
    source tools/debug/isurus_gdb.py

Or in ~/.gdbinit:
    python
    import sys
    sys.path.insert(0, "/path/to/isurus/tools/debug")
    import isurus_gdb
    isurus_gdb.register_isurus_printers()
    end

Security invariant:
    Values of type ``secret[T]`` (C type ``isurus_secret_*``) are ALWAYS
    displayed as ``<REDACTED secret[T]>`` with no child fields exposed so
    sensitive material is never printed into debugger logs or transcripts.
"""

from __future__ import annotations

import re

try:
    import gdb  # type: ignore
    import gdb.printing  # type: ignore
except ImportError:  # pragma: no cover - allows syntax/import check outside GDB
    gdb = None


MAX_DISPLAY_ITEMS = 64


def _safe_int(val, default: int = 0) -> int:
    try:
        return int(val)
    except Exception:
        return default


def _safe_cstr(ptr, max_len: int = 256) -> str:
    try:
        addr = int(ptr)
    except Exception:
        return "<invalid>"
    if addr == 0:
        return "null"
    try:
        s = ptr.string(length=max_len)
        return repr(s)
    except Exception:
        try:
            s = ptr.string()
            if len(s) > max_len:
                return repr(s[:max_len]) + "..."
            return repr(s)
        except Exception:
            return f"<unreadable@{hex(addr)}>"


def _deref_if_pointer(val):
    if gdb is None:
        return val
    try:
        t = val.type.strip_typedefs()
        if t.code == gdb.TYPE_CODE_PTR:
            if int(val) == 0:
                return None
            return val.dereference()
        return val
    except Exception:
        return val


def _type_name(val) -> str:
    try:
        return str(val.type.unqualified().name or val.type)
    except Exception:
        return "<unknown>"


class IsurusStrPrinter:
    """Pretty-printer for ``isurus_str`` (const char*) and ``isurus_str_t``."""

    def __init__(self, val):
        self.val = val

    def to_string(self) -> str:
        if gdb is None:
            return "<isurus_str>"
        try:
            t = self.val.type.strip_typedefs()
            if t.code == gdb.TYPE_CODE_PTR:
                return _safe_cstr(self.val)
            # Struct fat-pointer representation: { data/ptr, len }
            field_names = {f.name for f in t.fields()}
            ptr_field = "data" if "data" in field_names else ("ptr" if "ptr" in field_names else None)
            if ptr_field is not None:
                ptr = self.val[ptr_field]
                if "len" in field_names:
                    length = _safe_int(self.val["len"])
                    if int(ptr) == 0:
                        return f'"" (len={length})'
                    clamped = max(0, min(length, 256))
                    try:
                        text = ptr.string(length=clamped)
                        suffix = "..." if length > clamped else ""
                        return f'"{text}{suffix}" (len={length})'
                    except Exception:
                        return f"<unreadable@{hex(int(ptr))}> (len={length})"
                return _safe_cstr(ptr)
            return str(self.val)
        except Exception as exc:
            return f"<isurus_str error: {exc}>"


class IsurusVecPrinter:
    """Pretty-printer for Perceus RC ``isurus_vec_*`` / ``isurus_vec_*_buf``."""

    def __init__(self, val):
        self.val = val

    def _buf(self):
        return _deref_if_pointer(self.val)

    def to_string(self) -> str:
        buf = self._buf()
        if buf is None:
            return "vec(null)"
        try:
            rc = _safe_int(buf["hdr"]["rc"])
            length = _safe_int(buf["len"])
            cap = _safe_int(buf["cap"])
            return f"vec(rc={rc}, len={length}, cap={cap})"
        except Exception as exc:
            return f"<vec error: {exc}>"

    def children(self):
        buf = self._buf()
        if buf is None:
            return
        try:
            length = _safe_int(buf["len"])
            data = buf["data"]
            if int(data) == 0 or length <= 0:
                return
            limit = min(length, MAX_DISPLAY_ITEMS)
            for i in range(limit):
                yield f"[{i}]", data[i]
            if length > limit:
                yield f"[... +{length - limit} more]", length - limit
        except Exception:
            return

    def display_hint(self) -> str:
        return "array"


class IsurusMapPrinter:
    """Pretty-printer for Perceus RC ``isurus_map_*`` / ``isurus_map_*_buf``."""

    def __init__(self, val):
        self.val = val

    def _buf(self):
        return _deref_if_pointer(self.val)

    def to_string(self) -> str:
        buf = self._buf()
        if buf is None:
            return "map(null)"
        try:
            rc = _safe_int(buf["hdr"]["rc"])
            length = _safe_int(buf["len"])
            cap = _safe_int(buf["cap"])
            return f"map(rc={rc}, len={length}, cap={cap})"
        except Exception as exc:
            return f"<map error: {exc}>"

    def children(self):
        buf = self._buf()
        if buf is None:
            return
        try:
            length = _safe_int(buf["len"])
            entries = buf["entries"]
            if int(entries) == 0 or length <= 0:
                return
            limit = min(length, MAX_DISPLAY_ITEMS)
            for i in range(limit):
                entry = entries[i]
                yield f"key[{i}]", entry["key"]
                yield f"val[{i}]", entry["val"]
        except Exception:
            return

    def display_hint(self) -> str:
        return "map"


class IsurusOptionPrinter:
    """Pretty-printer for ``opt[T]`` (``isurus_opt_*``)."""

    def __init__(self, val):
        self.val = val

    def to_string(self) -> str:
        try:
            if bool(self.val["is_some"]):
                return f"Some({self.val['value']})"
            return "None"
        except Exception as exc:
            return f"<Option error: {exc}>"

    def children(self):
        try:
            if bool(self.val["is_some"]):
                yield "value", self.val["value"]
        except Exception:
            return


class IsurusResultPrinter:
    """Pretty-printer for ``res[T, E]`` (``isurus_res_*``)."""

    def __init__(self, val):
        self.val = val

    def to_string(self) -> str:
        try:
            if bool(self.val["is_ok"]):
                return f"Ok({self.val['data']['ok']})"
            return f"Err({self.val['data']['err']})"
        except Exception as exc:
            return f"<Result error: {exc}>"

    def children(self):
        try:
            if bool(self.val["is_ok"]):
                yield "ok", self.val["data"]["ok"]
            else:
                yield "err", self.val["data"]["err"]
        except Exception:
            return


class IsurusSecretPrinter:
    """Redacting pretty-printer for ``secret[T]`` (``isurus_secret_*``).

    Never reads or exposes ``val['value']`` so secrets stay redacted in GDB
    frames, backtraces, MI frontends, and automated debug transcripts.
    """

    def __init__(self, val):
        self.val = val

    def to_string(self) -> str:
        tname = _type_name(self.val)
        inner = re.sub(r"^isurus_secret_", "", tname)
        return f"<REDACTED secret[{inner}]>"

    def children(self):
        return iter(())


def _lookup_isurus_type(val):
    if gdb is None:
        return None
    raw_name = _type_name(val)
    try:
        unqual = val.type.unqualified()
        target_name = str(unqual.name or "")
    except Exception:
        target_name = ""

    for name in (raw_name, target_name):
        if not name:
            continue
        if name.startswith("isurus_secret_"):
            return IsurusSecretPrinter(val)
        if name in ("isurus_str", "isurus_str_t"):
            return IsurusStrPrinter(val)
        if name.startswith("isurus_opt_") and not name.endswith("_t"):
            return IsurusOptionPrinter(val)
        if name.startswith("isurus_res_") and not name.endswith("_t"):
            return IsurusResultPrinter(val)
        if name.startswith("isurus_vec_") and (name.endswith("_buf") or name.endswith("_buf *")):
            return IsurusVecPrinter(val)
        if name.startswith("isurus_map_") and (name.endswith("_buf") or name.endswith("_buf *")):
            return IsurusMapPrinter(val)

    # Fallback check for typedef'd vec/map handles (pointer to *_buf with hdr.rc)
    try:
        t = val.type.strip_typedefs()
        if t.code == gdb.TYPE_CODE_PTR:
            tgt = t.target().strip_typedefs()
            if tgt.code == gdb.TYPE_CODE_STRUCT:
                fnames = {f.name for f in tgt.fields()}
                if {"hdr", "len", "cap", "data"}.issubset(fnames):
                    return IsurusVecPrinter(val)
                if {"hdr", "len", "cap", "entries"}.issubset(fnames):
                    return IsurusMapPrinter(val)
    except Exception:
        pass
    return None


def build_pretty_printer():
    if gdb is None:
        return None
    pp = gdb.printing.RegexpCollectionPrettyPrinter("isurus")
    pp.add_printer("isurus_secret", r"^isurus_secret_.*$", IsurusSecretPrinter)
    pp.add_printer("isurus_str", r"^isurus_str(_t)?$", IsurusStrPrinter)
    pp.add_printer("isurus_opt", r"^isurus_opt_.*$", IsurusOptionPrinter)
    pp.add_printer("isurus_res", r"^isurus_res_.*$", IsurusResultPrinter)
    pp.add_printer("isurus_vec", r"^isurus_vec_.*_buf(\s*\*)?$", IsurusVecPrinter)
    pp.add_printer("isurus_map", r"^isurus_map_.*_buf(\s*\*)?$", IsurusMapPrinter)
    return pp


def register_isurus_printers(objfile=None) -> bool:
    """Register Isurus pretty-printers with GDB."""
    if gdb is None:
        return False
    pp = build_pretty_printer()
    if objfile is None:
        gdb.printing.register_pretty_printer(gdb.current_objfile(), pp, replace=True)
        gdb.pretty_printers.append(_lookup_isurus_type)
    else:
        gdb.printing.register_pretty_printer(objfile, pp, replace=True)
    return True


if gdb is not None:
    register_isurus_printers()

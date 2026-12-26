"""LLDB summary and synthetic children providers for Isurus C99 runtime types.

Usage inside LLDB:
    command script import tools/debug/isurus_lldb.py

Or in ~/.lldbinit:
    command script import /path/to/isurus/tools/debug/isurus_lldb.py

Security invariant:
    Values of type ``secret[T]`` (C type ``isurus_secret_*``) are ALWAYS
    summarized as ``<REDACTED secret[T]>`` with zero synthetic children so
    secret material is never displayed by LLDB.
"""

from __future__ import annotations

import re

try:
    import lldb  # type: ignore
except ImportError:  # pragma: no cover - allows syntax/import check outside LLDB
    lldb = None


MAX_DISPLAY_ITEMS = 64


def _child_int(valobj, name: str, default: int = 0) -> int:
    try:
        child = valobj.GetChildMemberWithName(name)
        if not child or not child.IsValid():
            return default
        return int(child.GetValueAsSigned(default))
    except Exception:
        return default


def _deref_if_ptr(valobj):
    try:
        if valobj.TypeIsPointerType():
            if valobj.GetValueAsUnsigned(0) == 0:
                return None
            return valobj.Dereference()
        return valobj
    except Exception:
        return None


def _read_cstr(ptr_valobj, max_len: int = 256) -> str:
    try:
        addr = ptr_valobj.GetValueAsUnsigned(0)
        if addr == 0:
            return "null"
        summary = ptr_valobj.GetSummary()
        if summary:
            return summary
        err = lldb.SBError()
        raw = ptr_valobj.GetProcess().ReadCStringFromMemory(addr, max_len, err)
        if err.Success() and raw is not None:
            return repr(raw)
        return f"<unreadable@{hex(addr)}>"
    except Exception:
        return "<invalid>"


def isurus_str_summary(valobj, _internal_dict) -> str:
    """Summary provider for ``isurus_str`` and ``isurus_str_t``."""
    if lldb is None or not valobj.IsValid():
        return "<invalid>"
    try:
        if valobj.TypeIsPointerType():
            return _read_cstr(valobj)
        data = valobj.GetChildMemberWithName("data")
        if not data or not data.IsValid():
            data = valobj.GetChildMemberWithName("ptr")
        len_obj = valobj.GetChildMemberWithName("len")
        if data and data.IsValid():
            if len_obj and len_obj.IsValid():
                length = int(len_obj.GetValueAsSigned(0))
                return f"{_read_cstr(data, max(1, min(length + 1, 256)))} (len={length})"
            return _read_cstr(data)
        return valobj.GetValue() or "<isurus_str>"
    except Exception as exc:
        return f"<isurus_str error: {exc}>"


def isurus_secret_summary(valobj, _internal_dict) -> str:
    """Redacted summary for ``secret[T]`` (never inspects ``value``)."""
    try:
        tname = valobj.GetTypeName() or "T"
        inner = re.sub(r"^isurus_secret_", "", tname)
        return f"<REDACTED secret[{inner}]>"
    except Exception:
        return "<REDACTED secret[T]>"


class IsurusSecretSyntheticProvider:
    """Always hides all child fields of ``secret[T]`` in LLDB."""

    def __init__(self, valobj, _internal_dict):
        self.valobj = valobj

    def num_children(self) -> int:
        return 0

    def get_child_index(self, _name: str) -> int:
        return -1

    def get_child_at_index(self, _index: int):
        return None

    def update(self) -> bool:
        return False


def isurus_opt_summary(valobj, _internal_dict) -> str:
    """Summary provider for ``opt[T]`` (``isurus_opt_*``)."""
    try:
        is_some = _child_int(valobj, "is_some", 0) != 0
        if not is_some:
            return "None"
        inner = valobj.GetChildMemberWithName("value")
        text = inner.GetSummary() or inner.GetValue() or "<value>"
        return f"Some({text})"
    except Exception as exc:
        return f"<Option error: {exc}>"


def isurus_res_summary(valobj, _internal_dict) -> str:
    """Summary provider for ``res[T, E]`` (``isurus_res_*``)."""
    try:
        is_ok = _child_int(valobj, "is_ok", 0) != 0
        data = valobj.GetChildMemberWithName("data")
        if is_ok:
            inner = data.GetChildMemberWithName("ok")
            text = inner.GetSummary() or inner.GetValue() or "<ok>"
            return f"Ok({text})"
        inner = data.GetChildMemberWithName("err")
        text = inner.GetSummary() or inner.GetValue() or "<err>"
        return f"Err({text})"
    except Exception as exc:
        return f"<Result error: {exc}>"


def isurus_vec_summary(valobj, _internal_dict) -> str:
    """Summary provider for Perceus RC ``isurus_vec_*_buf``."""
    buf = _deref_if_ptr(valobj)
    if buf is None:
        return "vec(null)"
    try:
        hdr = buf.GetChildMemberWithName("hdr")
        rc = _child_int(hdr, "rc", 0)
        length = _child_int(buf, "len", 0)
        cap = _child_int(buf, "cap", 0)
        return f"vec(rc={rc}, len={length}, cap={cap})"
    except Exception as exc:
        return f"<vec error: {exc}>"


class IsurusVecSyntheticProvider:
    """Synthetic children provider for Perceus RC ``isurus_vec_*_buf``."""

    def __init__(self, valobj, _internal_dict):
        self.valobj = valobj
        self._buf = None
        self._data = None
        self._len = 0
        self._elem_size = 0
        self._elem_type = None
        self.update()

    def update(self) -> bool:
        self._buf = _deref_if_ptr(self.valobj)
        self._data = None
        self._len = 0
        self._elem_size = 0
        self._elem_type = None
        if self._buf is None or not self._buf.IsValid():
            return False
        length = _child_int(self._buf, "len", 0)
        data = self._buf.GetChildMemberWithName("data")
        if not data or not data.IsValid() or data.GetValueAsUnsigned(0) == 0 or length <= 0:
            return False
        self._len = min(length, MAX_DISPLAY_ITEMS)
        self._data = data
        self._elem_type = data.GetType().GetPointeeType()
        self._elem_size = self._elem_type.GetByteSize()
        return False

    def num_children(self) -> int:
        return self._len

    def get_child_index(self, name: str) -> int:
        try:
            return int(name.lstrip("[").rstrip("]"))
        except Exception:
            return -1

    def get_child_at_index(self, index: int):
        if index < 0 or index >= self._len or self._data is None or self._elem_size <= 0:
            return None
        offset = index * self._elem_size
        return self._data.CreateChildAtOffset(f"[{index}]", offset, self._elem_type)


def isurus_map_summary(valobj, _internal_dict) -> str:
    """Summary provider for Perceus RC ``isurus_map_*_buf``."""
    buf = _deref_if_ptr(valobj)
    if buf is None:
        return "map(null)"
    try:
        hdr = buf.GetChildMemberWithName("hdr")
        rc = _child_int(hdr, "rc", 0)
        length = _child_int(buf, "len", 0)
        cap = _child_int(buf, "cap", 0)
        return f"map(rc={rc}, len={length}, cap={cap})"
    except Exception as exc:
        return f"<map error: {exc}>"


class IsurusMapSyntheticProvider:
    """Synthetic children provider for Perceus RC ``isurus_map_*_buf``."""

    def __init__(self, valobj, _internal_dict):
        self.valobj = valobj
        self._buf = None
        self._entries = None
        self._len = 0
        self._entry_size = 0
        self._entry_type = None
        self.update()

    def update(self) -> bool:
        self._buf = _deref_if_ptr(self.valobj)
        self._entries = None
        self._len = 0
        self._entry_size = 0
        self._entry_type = None
        if self._buf is None or not self._buf.IsValid():
            return False
        length = _child_int(self._buf, "len", 0)
        entries = self._buf.GetChildMemberWithName("entries")
        if (
            not entries
            or not entries.IsValid()
            or entries.GetValueAsUnsigned(0) == 0
            or length <= 0
        ):
            return False
        self._len = min(length, MAX_DISPLAY_ITEMS)
        self._entries = entries
        self._entry_type = entries.GetType().GetPointeeType()
        self._entry_size = self._entry_type.GetByteSize()
        return False

    def num_children(self) -> int:
        return self._len

    def get_child_index(self, name: str) -> int:
        try:
            return int(name.lstrip("[").rstrip("]"))
        except Exception:
            return -1

    def get_child_at_index(self, index: int):
        if index < 0 or index >= self._len or self._entries is None or self._entry_size <= 0:
            return None
        offset = index * self._entry_size
        return self._entries.CreateChildAtOffset(f"[{index}]", offset, self._entry_type)


def __lldb_init_module(debugger, _internal_dict) -> None:
    """Register Isurus summary & synthetic providers in LLDB."""
    mod = __name__
    commands = [
        f'type summary add --no-value -F {mod}.isurus_secret_summary -x "^isurus_secret_.*$" -w isurus',
        f'type synthetic add -l {mod}.IsurusSecretSyntheticProvider -x "^isurus_secret_.*$" -w isurus',
        f'type summary add -F {mod}.isurus_str_summary -x "^isurus_str(_t)?$" -w isurus',
        f'type summary add -F {mod}.isurus_opt_summary -x "^isurus_opt_.*$" -w isurus',
        f'type summary add -F {mod}.isurus_res_summary -x "^isurus_res_.*$" -w isurus',
        f'type summary add -F {mod}.isurus_vec_summary -x "^isurus_vec_.*_buf(\\s*\\*)?$" -w isurus',
        f'type synthetic add -l {mod}.IsurusVecSyntheticProvider -x "^isurus_vec_.*_buf(\\s*\\*)?$" -w isurus',
        f'type summary add -F {mod}.isurus_map_summary -x "^isurus_map_.*_buf(\\s*\\*)?$" -w isurus',
        f'type synthetic add -l {mod}.IsurusMapSyntheticProvider -x "^isurus_map_.*_buf(\\s*\\*)?$" -w isurus',
        "type category enable isurus",
    ]
    for cmd in commands:
        debugger.HandleCommand(cmd)

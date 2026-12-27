# Gateway guide

This document is readable by the MCP gateway under `allow_paths = ["docs"]`.

Tool calls are checked against an allowlist, a capability budget, and a taint
boundary before any file read happens.

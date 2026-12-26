# isurus_config_12factor

Pure zero-capability Isurus 12-Factor App configuration parser & secret guard:
- `.env` line parsing (ignores comments/blank lines, strips surrounding quotes)
- Bounded integer & boolean env parsing
- Secret key detection & log redaction

# Security

Pretend is built to run hostile programs. Please report the following privately:

- a program escapes the emulator and reads, writes or executes something on the host
- a program crashes the engine, or uses memory or disk space beyond its limits
- output of a program causes the MCP server to access files outside its permitted folders

Use **Report a vulnerability** on the Security tab of the repository rather than a public issue. A small program that demonstrates the problem is the most useful attachment. Please send hashes instead of malware.

Programs that detect the emulator are not security issues. Report those as ordinary bugs.

## Running untrusted programs

- Leave the container enabled. It has no network access and a read-only file system. With `--here` the emulator is the only barrier.
- All sessions share one container, and a Python rule can reach every session in it. `PRETEND_CONTAINER=NAME` uses another container, for work that must stay separate.
- If you set `PRETEND_HOME`, choose a folder that only you can write to. It holds the keys that sign the snapshots in saved sessions.
- Only use `--trust` with sessions you created yourself, because it executes the Python rules stored in them and accepts the limits and the root folder that they name.
- The private keys of the certificate authorities in the simulated network are part of this repository, for every `--seed`. Never install one on a real machine.

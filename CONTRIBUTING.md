# Contributing

Thank you for your interest in Pretend. Bug reports, test programs and pull requests are all welcome.

## Reporting a program that does not run

Please include:

- the output of the failing command, including the `sure:` and `not seen:` lines
- the last lines of `pretend calls s1` and, for a crash, `pretend look s1 callers`
- the Windows build or Linux distribution the system files come from

If you can, reduce the problem to a small program of your own. Do not attach malware, copyrighted binaries or Windows system files. A hash is enough.

Vulnerabilities are handled separately, see [SECURITY.md](SECURITY.md).

## Pull requests

- Keep a pull request to one topic, and open an issue first for larger changes.
- Add a test that fails without the change. [docs/internals.md](docs/internals.md#tests) lists the suites.
- Fixes should be general. Special cases for a single program or protector are not accepted.
- Never return a plausible value for something that is not implemented. Stop with `Out::Unknown`, or mark the result as `Partial`.
- Treat everything that comes from the emulated program as hostile input.
- New entries in the tables of `crates/os/src/windows` often come from a computer in use. `python tools/foreign.py` finds those that belong to other products.
- Format Rust code with `cargo fmt`. Comments explain why, not what.
- Use [conventional commits](https://www.conventionalcommits.org): `fix: ...`, `feat: ...`, `docs: ...`.

## Licensing

Pretend is licensed under the [GNU General Public License, version 3](LICENSE), and contributions are accepted under the same license, including its [permission for the files that Pretend writes](docs/licenses.md#files-that-pretend-writes). They have to be your own work.

Do not copy or translate code from QEMU, Unicorn, Wine, ReactOS or similar projects, not even tables and whatever their license allows, and do not submit anything from leaked sources. Public documentation, papers and observed behavior are fine.

New dependencies need a permissive license and an entry in [docs/licenses.md](docs/licenses.md), which `python tools/licenses.py` verifies.

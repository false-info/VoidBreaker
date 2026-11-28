# VoidBreaker 2.0

Native x86-64 static-analysis foundation written in C++20, with runtime AVX2
dispatch and a scalar fallback. Detection-only: it does not generate exploits,
payloads or shellcode.

## Build (Void Linux)
Install `cmake`, `gcc` or `clang`, and `make`, then:

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j"$(nproc)"
ctest --test-dir build --output-on-failure
```

## Usage

```sh
./build/voidbreaker --help
./build/voidbreaker --backend auto ./some-file
./build/voidbreaker --recursive --json -o report.json ./project
```

Exit codes: `0` no findings, `1` operational error, `2` one or more findings.

## Scope
Source scanning uses a lightweight tokenizer and conservative rules. ELF and PE
support currently inspects selected structural and hardening metadata. See
`docs/architecture.md` for current limitations.

# VoidBreaker 2.0 architecture

VoidBreaker is a defensive static-analysis tool. It reports suspicious source
constructs and selected executable hardening metadata. Findings are indicators,
not proof of exploitability.

## Components
- `core`: bounded file reading, file classification, configuration and discovery.
- `scan`: scalar reference scanner, isolated AVX2 implementation and dispatch.
- `source`: comment-aware tokenizer and conservative call-pattern analysis.
- `binary/elf`: native ELF header and program-header inspection.
- `binary/pe`: native PE optional-header mitigation inspection.
- `analysis`: orchestration.
- `report`: terminal and JSON serialization.

## SIMD policy
The baseline application is not compiled with `-mavx2`. Only `src/scan/avx2.cpp`
is compiled with AVX2 enabled. Runtime CPU detection selects AVX2 only when
supported. Scalar scanning is the correctness reference.

## Limitations
The source tokenizer is intentionally lightweight, not a complete parser for
every supported language. ELF parsing currently supports little-endian ELF32/64
for selected program-header metadata. PE analysis reports selected DLL
characteristics. These results should not be treated as a complete compliance
or vulnerability verdict.

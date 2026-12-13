# Last Train

**Event:** Wanna Freshman 2026  
**Category:** Pwn  
**Author:** Hà Nhật Khoa · MSSV 25520854  
**Team:** UIT-PetrolStation  
**Binary:** `chall` · Linux x86-64 ELF  
**Flag:** `W1{l4st_tr41n_hhn_wr4par0und}`

## Overview

The program reads an 80-byte note, validates it, appends the note to a format string, and passes that string to `printf`. The format string already ends with `%hhn`, and the program supplies the address of a gate byte as the corresponding argument. A 71-letter note makes `%hhn` write the value `0x37` (`'7'`) to that byte. The success branch then calls `system("/bin/sh")`.

## Challenge and initial observation

The provided archive contains a single executable named `chall`. Running it prints the Last Train banner and waits at the `Note>` prompt. An arbitrary input is rejected, so I inspected the binary and its validation routine before choosing a payload.

<!-- IMAGE PLACEHOLDER: terminal showing ./chall and the Note> prompt -->

## Binary reconnaissance

I first identified the file type and enabled mitigations, then searched its strings and symbols for the input and success paths.

```bash
file chall
checksec --file=chall
strings -a -n 4 chall
nm -an chall
```

`chall` is a dynamically linked x86-64 ELF with symbols. `checksec` reports Full RELRO, a stack canary, NX, and PIE. Those protections make a conventional stack overwrite or fixed-address jump unattractive, so I focused on how the note reaches `printf`.

The strings include the `Note>` prompt, ticket acceptance and rejection messages, and `/bin/sh`. The symbol table retains `read_exact`, `valid_note`, and `main`, which makes it possible to follow the program directly in a disassembler.

<!-- IMAGE PLACEHOLDER: terminal output for file, checksec, and relevant symbols -->

## Program analysis

### Reading and validating the note

`main` calls `read_exact(0, note, 0x50)`. The helper loops until it has read all `0x50` bytes, or 80 bytes, so the input must be exactly that length.

`valid_note` accepts a nonempty prefix of ASCII letters followed by NUL bytes. A note containing 80 letters is rejected, as is an empty note. Once it sees the first NUL, the validator requires every remaining byte in the 80-byte input to also be NUL.

That validation rule permits a 71-letter string followed by nine NUL bytes. The letters are used in the format string, while the NUL padding satisfies the exact-length read and validator.

<!-- IMAGE PLACEHOLDER: disassembly or pseudocode for read_exact and valid_note -->

### Format string construction

After validation, `main` fills a 240-byte buffer with `#`, adds a NUL terminator, and concatenates the note. It then appends the fixed format specifier `%hhn` and calls `printf(format, &gate)`.

The note itself cannot contain `%` because the validator only accepts letters. The program still creates a format-string write by appending `%hhn` itself and passing the gate address as the next variadic argument. The input controls the number of characters printed before the write.

<!-- IMAGE PLACEHOLDER: main disassembly highlighting memset, strcat, appended %hhn, printf, and success branch -->

## Payload calculation

Before `%hhn`, `printf` emits the 240 `#` characters followed by the note. `%hhn` stores the low byte of that count.

```text
gate = (240 + note_length) mod 256
gate must equal 0x37, or 55
note_length ≡ 55 - 240 (mod 256)
note_length ≡ 71 (mod 256)
```

The validator allows lengths from 1 through 79, so 71 is the only valid length in range.

```text
240 + 71 = 311
311 mod 256 = 55 = 0x37 = '7'
```

The complete input is 80 bytes:

```python
payload = b"A" * 71 + b"\x00" * 9
```

The first NUL ends the note when `strcat` appends it. The nine NUL bytes are not added to the format string.

## Exploit

```python
from pwn import *

io = remote("45.122.249.68", 10336)
payload = b"A" * 71 + b"\x00" * 9

io.sendafter(b"Note> ", payload)
io.interactive()
```

The same payload can be tested against a local copy by replacing `remote(...)` with `process("./chall")`.

## Result

The gate byte becomes `0x37`, the program accepts the ticket, and the success path opens a shell. The flag is `W1{l4st_tr41n_hhn_wr4par0und}`.

<!-- IMAGE PLACEHOLDER: accepted-ticket output and shell or flag result -->

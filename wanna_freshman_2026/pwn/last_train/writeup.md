# Last Train

**Wanna Freshman 2026 · Pwn**<br>
**Author:** Hà Nhật Khoa · MSSV 25520854<br>
**Team:** UIT-PetrolStation<br>
**Binary:** `chall`<br>
**Flag:** `W1{l4st_tr41n_hhn_wr4par0und}`

## 1. Challenge

The `last_train.tar` archive contains a single file named `chall`. The flag format for this competition is `W1{...}`.

### Running the program

When I run the program, it waits for a message at the `Note>` prompt.

<!-- IMAGE PLACEHOLDER: terminal showing ./chall and the Note> prompt -->

After entering a message, I do not see a response. I try an arbitrary string and get `Ticket rejected`, with the remaining input appearing after `cmd`. This suggests that the program expects input with a specific length.

<!-- IMAGE PLACEHOLDER: terminal showing the rejected ticket and remaining input -->

## 2. Binary reconnaissance

I use `file` to identify `chall`, then check the protections reported by `checksec`. The `not stripped` text at the end of `file`'s output means the binary still has symbol information, including function names.

<!-- IMAGE PLACEHOLDER: file and checksec output for chall -->

The executable has the standard protections enabled: Full RELRO, stack canary, NX, and PIE. These make a conventional stack overwrite or a fixed-address jump less appealing, so I look for a logic or format-string bug that can change a condition directly without controlling RIP or leaking an address.

### The two ticket messages

The output of `strings` contains the station message and the `Note>` prompt I saw when running the program. Just below those strings are two ticket messages, one for rejection and one for acceptance.

<!-- IMAGE PLACEHOLDER: strings output showing the prompt and ticket messages -->

The symbol table still contains `read_exact`, `valid_note`, and `main`, so I can trace the program using those functions instead of searching only by address.

<!-- IMAGE PLACEHOLDER: symbol table showing read_exact, valid_note, and main -->

## 3. Program analysis

### The `main` function

I start from the two messages I saw in the terminal. In the decompiled view, the station message appears on line 13, just before the `Note>` prompt on line 14.

The `system("/bin/sh")` call on line 29 is the goal. I need to provide input that reaches this line. After printing `Note>`, `main` calls `read_exact(0, note, 0x50)` to read the input.

<!-- IMAGE PLACEHOLDER: decompiled main function showing the prompt, input read, and system call -->

### Reading and validating the note

The `read_exact` function repeatedly calls `read()` until it has received 80 bytes in total. The payload must therefore be exactly 80 bytes.

The validator examines at most 80 bytes. Before the first NUL byte, every byte must be an ASCII letter from `A` to `Z` or `a` to `z`. It rejects an empty string and a full 80-byte string without a NUL. After the first NUL, all remaining bytes must also be NUL.

The hexadecimal values `0x40`, `0x5A`, `0x60`, and `0x7A` mark the boundaries of the uppercase and lowercase ASCII letter ranges.

<!-- IMAGE PLACEHOLDER: decompiled or disassembled valid_note function and its character checks -->

### What happens after validation

After the note passes validation, the program initializes a 240-byte buffer with the character `#` using `memset(s, 35, 0xF0uLL)`. ASCII value 35 is `#`, and `0xF0` is 240. It then runs `strcat(s, src)`, appending the note after those 240 characters, followed by the fixed `%hhn` format specifier.

The program calls `printf` with `s` as its format string and the address of `n55` as the next argument. The goal is to make `n55` equal 55 so the program takes the success branch and calls `system`.

`printf` receives a format string constructed by the program. The note cannot contain `%` because the validator only allows letters, but the program always appends `%hhn` and passes `&n55` as its corresponding argument. This is a constrained format-string write. I control the number of printed characters, while the write target and format specifier are fixed.

<!-- IMAGE PLACEHOLDER: disassembly showing memset, strcat, appended %hhn, printf, and the n55 check -->

## 4. Payload calculation

The string printed before `%hhn` contains 240 `#` characters and `n` letters. Since `%hhn` writes only the low byte of the character count, the value written to `n55` is calculated modulo 256.

```text
n55 = (240 + n) mod 256
Required value: n55 = 55
n ≡ 71 (mod 256)
```

The validator allows a note length from 1 to 79, so the only valid solution in that range is `n = 71`.

```text
240 + 71 = 311
311 mod 256 = 55
```

The payload consists of 71 letters followed by nine NUL bytes. The note is 80 bytes long, as required by `read_exact`.

```python
payload = b"A" * 71 + b"\x00" * 9
```

`strcat` copies only the 71 `A` characters. The nine trailing NUL bytes remain in the input buffer and are accepted as padding by the validator.

## 5. Exploit script

```python
from pwn import *

p = remote("45.122.249.68", 10336)
payload = b"A" * 71 + b"\x00" * 9

p.sendafter(b"Note> ", payload)
p.interactive()
```

## 6. Result

The payload changes `n55` to 55, the program accepts the ticket, and the success path opens a shell.

**Flag:** `W1{l4st_tr41n_hhn_wr4par0und}`

<!-- IMAGE PLACEHOLDER: accepted-ticket output and shell or flag result -->

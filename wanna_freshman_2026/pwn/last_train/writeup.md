# Last Train

**Wanna Freshman 2026 · Pwn**<br>
**Author:** Hà Nhật Khoa · MSSV 25520854<br>
**Team:** UIT-PetrolStation<br>
**Binary:** `chall`<br>


## Challenge

The `last_train.tar` archive contains a single file named `chall`. The flag format for this competition is `W1{...}`.
<img width="1071" height="358" alt="image" src="https://github.com/user-attachments/assets/b48d3b89-2135-4880-8bb4-58750377dd1e" />


### Running the program

When I run the program, it waits for a message at the `Note>` prompt.

<img width="1205" height="345" alt="image" src="https://github.com/user-attachments/assets/fea4c271-1d68-4590-b37a-bff8096ffef2" />


After entering a message, I do not see a response. I try an arbitrary string and get `Ticket rejected`, with the remaining input appearing after `cmd`. This suggests that the program expects input with a specific length.



## Binary reconnaissance

I use `file` to identify `chall`, then check the protections reported by `checksec`. The `not stripped` text at the end of `file`'s output means the binary still has symbol information, including function names.

<img width="831" height="313" alt="image" src="https://github.com/user-attachments/assets/7e14cebd-a487-4cfe-80da-de7672261840" />



The executable has the standard protections enabled: Full RELRO, stack canary, NX, and PIE. These make a conventional stack overwrite or a fixed-address jump less appealing, so I look for a logic or format-string bug that can change a condition directly without controlling RIP or leaking an address.

### The two ticket messages

The output of `strings` contains the station message and the `Note>` prompt I saw when running the program. Just below those strings are two ticket messages, one for rejection and one for acceptance.

<img width="1310" height="870" alt="image" src="https://github.com/user-attachments/assets/c7ce2f59-f8f0-42dd-a36a-a07c66986bc1" />


The symbol table still contains `read_exact`, `valid_note`, and `main`, so I can trace the program using those functions instead of searching only by address.



## Program analysis

### The `main` function

I start from the two messages I saw in the terminal. In the decompiled view, the station message appears on line 13, just before the `Note>` prompt on line 14.

The `system("/bin/sh")` call on line 29 is the goal. I need to provide input that reaches this line. After printing `Note>`, `main` calls `read_exact(0, note, 0x50)` to read the input.

<img width="781" height="703" alt="image" src="https://github.com/user-attachments/assets/d2ba913a-7f41-4057-bc01-7d49258cb658" />


### Reading and validating the note

The `read_exact` function repeatedly calls `read()` until it has received 80 bytes in total. The payload must therefore be exactly 80 bytes.

<img width="607" height="381" alt="image" src="https://github.com/user-attachments/assets/2042be0c-9620-46d7-b880-e7d7afb8a0da" />


The validator examines at most 80 bytes. Before the first NUL byte, every byte must be an ASCII letter from `A` to `Z` or `a` to `z`. It rejects an empty string and a full 80-byte string without a NUL. After the first NUL, all remaining bytes must also be NUL.

The hexadecimal values `0x40`, `0x5A`, `0x60`, and `0x7A` mark the boundaries of the uppercase and lowercase ASCII letter ranges.

<img width="638" height="465" alt="image" src="https://github.com/user-attachments/assets/fc923d30-3801-4e6e-a7a5-aefcdc68f300" />




After the note passes validation, the program initializes a 240-byte buffer with the character `#` using `memset(s, 35, 0xF0uLL)`. ASCII value 35 is `#`, and `0xF0` is 240. It then runs `strcat(s, src)`, appending the note after those 240 characters, followed by the fixed `%hhn` format specifier.

<img width="449" height="358" alt="image" src="https://github.com/user-attachments/assets/45e0a36a-8561-4711-aec3-2f634af851da" />


The program calls `printf` with `s` as its format string and the address of `n55` as the next argument. The goal is to make `n55` equal 55 so the program takes the success branch and calls `system`.

`printf` receives a format string constructed by the program. The note cannot contain `%` because the validator only allows letters, but the program always appends `%hhn` and passes `&n55` as its corresponding argument. This is a constrained format-string write. I control the number of printed characters, while the write target and format specifier are fixed.



## Payload calculation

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

## Exploit script

```python
from pwn import *

p = remote("45.122.249.68",10386)

elf = ELF('./chall')

offset = 71
payload = b'A' * offset 
payload = payload.ljust(80,b'\x00')
p.recvuntil(b"> ")
p.sendline(payload)
p.interactive()

```

## Result

The payload changes `n55` to 55, the program accepts the ticket, and the success path opens a shell.

**Flag:** `W1{l4st_tr41n_hhn_wr4par0und}`

<img width="1862" height="984" alt="image" src="https://github.com/user-attachments/assets/88e6fd85-e072-4953-9340-b2f63a2c723b" />


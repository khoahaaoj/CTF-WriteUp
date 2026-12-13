# Death Battle

**Wanna Freshman 2026 · Pwn**<br>
**Author:** Hà Nhật Khoa · MSSV 25520854<br>
**Team:** UIT-PetrolStation<br>
**Binary:** `arena`<br>
**Techniques:** Integer truncation · Stack buffer overflow · ret2win<br>
**Flag:** `W1{th3_l4st_ch4mp10n_st4nds}`

## 1. Challenge

The `death_battle.tar` archive contains one file, `arena`. The flag format for the competition is `W1{...}`.

## 2. Binary reconnaissance

I use `file` to identify `arena`, then check the protections reported by `checksec`. The `not stripped` text at the end of `file`'s output means that the binary still has symbol information, including function names.

<!-- IMAGE PLACEHOLDER: file and checksec output for arena -->

The `checksec` results show that the binary has no stack canary. I therefore do not need to leak a canary before overwriting the saved RIP. NX is enabled, so I do not place shellcode on the stack. Instead, I look for a function already present in the program. PIE is disabled, so function addresses stay the same between runs. The `win` symbol can be read directly at `0x4011b6`. RELRO is Partial, which does not affect this exploit.

Running `nm arena` reveals one suspicious function named `win`.

<!-- IMAGE PLACEHOLDER: nm arena output highlighting win -->

I then use `objdump` to inspect the `win` function. The instruction at `0x4011e2` calls `system`, so a ret2win approach looks promising.

```bash
objdump -M intel -d --disassemble=win arena
```

<!-- IMAGE PLACEHOLDER: objdump output for win showing the system call -->

## 3. Running the game to identify its control flow

The champion selection screen offers Sun Wukong with 100 HP and 30 damage, or Erlang Shen with 120 HP and 24 damage.

<!-- IMAGE PLACEHOLDER: champion selection screen -->

The decompiled program has four main stages: `choose_hero`, `tournament`, `seal_shop`, and `archive`.

<!-- IMAGE PLACEHOLDER: IDA pseudocode showing the four main stages -->

The `tournament` function contains the line `*a1 += 5000`. At the start, `a1` is zero. Both hero choices lead through the two fights and grant 5,000 gold, so I focus on reaching the shop. Selecting Sun Wukong and choosing Attack six times completes both fights. Together with the hero selection, this is seven inputs of `1` before the shop.

The shop asks for a quantity from 1 to 40 but does not show the unit price. I first enter `1`. The transaction is accepted, but the game moves to the archive and ends while the archive is still locked. This shows that the player needs at least 20 seals.

<!-- IMAGE PLACEHOLDER: reward, shop prompt, and the one-seal locked archive -->

I then try values in the allowed range from 1 to 40. When I enter `22`, the transaction passes and the archive opens.

<!-- IMAGE PLACEHOLDER: terminal showing the successful purchase of 22 seals and archive opening -->

## 4. The archive input and stack overflow

I inspect the decompiled `archive` function and its assembly. Before the call to `fread`, the address in `rax` is set to `[rbp-0x50]`, which places the input buffer 0x50 bytes below the saved RBP. The `rdx` argument is `0x68`, so the read can accept 104 bytes.

<!-- IMAGE PLACEHOLDER: archive pseudocode and objdump output showing rbp-0x50 and fread size 0x68 -->

The offset from the start of the buffer to the saved RIP is `0x50 + 8`, or 88 bytes. The read accepts 104 bytes, enough for the 88-byte offset, an 8-byte `ret` gadget, and the 8-byte address of `win`.

On 64-bit Linux, the stack must follow the System V AMD64 alignment rule before a function calls library routines such as `system()` or `printf()`. Returning directly to `win` misaligns RSP by eight bytes and can cause a fault inside `system`. I place a standalone `ret` gadget before `win`. It consumes one more stack qword and restores the required alignment.

<!-- IMAGE PLACEHOLDER: stack layout or debugger view showing the saved RIP offset -->

## 5. Exploit script

```python
from pwn import *

context.arch = "amd64"
elf = context.binary = ELF("./arena", checksec=False)
p = remote("45.122.249.68", 10399)

p.sendlineafter(b"> ", b"1")
for _ in range(6):
    p.sendlineafter(b"> ", b"1")
p.sendlineafter(b"(1-40)\n", b"22")

ret = ROP(elf).find_gadget(["ret"]).address
payload = b"A" * 88 + p64(ret) + p64(elf.symbols["win"])
payload = payload.ljust(104, b"B")
p.sendafter(b"Write your champion's inscription:\n", payload)
p.interactive()
```

The payload already contains 104 bytes: 88 bytes of padding, the 8-byte `ret` address, and the 8-byte `win` address. The `ljust` call therefore leaves it unchanged.

## 6. Result

After reaching the shell, I return to the root directory and read `flag.txt`.

**Flag:** `W1{th3_l4st_ch4mp10n_st4nds}`

<!-- IMAGE PLACEHOLDER: shell output showing the flag -->

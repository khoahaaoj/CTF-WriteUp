# understand_the_flow — 25 lệnh VM, 139 nét vẽ và một bức tranh trong RAM

#BackdoorCTF2026 #Rev #UEFI #x86_64 #Bytecode-VM #QEMU

## Challenge

Đề gồm archive `dist.zip` với file `dist/BOOTX64.EFI` và `dist/README`. README yêu cầu đi theo các nét trên canvas: hàng từ trái sang phải, cột từ dưới lên, rồi xoắn ốc theo chiều kim đồng hồ. Chạy từng chuyển động sẽ hiện artwork chứa flag dạng `FLAG{...}`.

**File đề gốc:** `dist/BOOTX64.EFI` — ứng dụng UEFI x86-64; `dist/README` — hướng dẫn đường đi.

**File lời giải trong repo:** `solve.py` giải mã và dựng canvas; `input.txt` lưu chương trình VM; `canvas.txt` lưu canvas kết quả. Các file này được tạo để tái hiện lời giải, không thuộc gói đề ban đầu.

Mình thử nhập `123` ở prompt của `BOOTX64.EFI`. Chương trình trả lời đúng một câu.

```text
the art is on the canvas
```

`123` thậm chí còn không qua được bước kiểm tra độ dài Base64. Vậy dựa vào đâu để biết đã giải đúng?

Câu trả lời nằm trong một buffer dài 1.456 byte. Để đọc được nó, mình phải hiểu cách chương trình biến input thành các nét vẽ, rồi tìm ra **thời điểm** từng nét làm thay đổi canvas. Sai thời điểm, dù đi đúng từng ô theo README, hình vẫn chỉ là nhiễu.

[Challenge](#challenge) · [Quick start](#quick-start) · [PE layout](#pe-layout) · [Control flow](#control-flow) · [Bytecode VM](#bytecode-vm) · [Canvas](#canvas) · [Traversal](#traversal) · [Assembler](#assembler) · [Verification](#verification) · [Flag](#flag)

## Quick start

Để xem kết quả ngay, chạy [solve.py](./solve.py) bằng Python 3 trong thư mục này. Script chỉ dùng standard library và đọc trực tiếp [BOOTX64.EFI](./dist/BOOTX64.EFI).

```bash
python3 solve.py
```

Dòng đầu là chương trình VM đã encode Base64 để nhập vào EFI. Các dòng tiếp theo là ASCII art. Đọc từng chữ từ trên xuống. Mình đã lưu riêng [input.txt](./input.txt) và [canvas.txt](./canvas.txt) để tiện đối chiếu.

Có hai cách đi đến cùng một kết quả trong bài này.

- **Python** — `strokes()` tạo đường đi và `paint()` mô phỏng cách cập nhật canvas.
- **UEFI** — `efi_input()` tạo chương trình cho VM thật. Chạy binary trong QEMU rồi dùng GDB đọc canvas sau khi vẽ.

Hai cách này cho phép so sánh từng byte trước khi chuyển thành hình.

## PE layout

[README](./dist/README) mô tả ba chuyển động liên tiếp.

> The conductor's instructions are short. Follow the path: go row by row left to right, column by column down to up, and then a spiral inward with the clock from the start .
> Play every movement in order and then you will see the art.

Cụm *row by row* và *column by column* gợi ý một ma trận. Còn *the conductor's instructions are short* trở nên dễ hiểu hơn khi tìm thấy giới hạn số instruction trong VM.

```bash
file dist/BOOTX64.EFI
objdump -p dist/BOOTX64.EFI
objdump -h dist/BOOTX64.EFI
objdump -d -Mintel -j .text dist/BOOTX64.EFI > main.asm
```

Binary là một **PE32+ EFI application** cho x86-64, có 12 section. `AddressOfEntryPoint` là `0x1dc0` và preferred image base là `0x3b6eb0000`. Mình dùng **RVA** xuyên suốt bài vì OVMF có thể load image ở địa chỉ khác.

| Section | RVA | File offset | Virtual size | Vai trò trong bài |
|---|---:|---:|---:|---|
| `.text` | `0x1000` | `0x0400` | `0x1a00` | Entry point và dispatcher |
| `sysconf` | `0x3000` | `0x1e00` | `0x0360` | UEFI console và input |
| `appinit` | `0x4000` | `0x2200` | `0x09b0` | Base64 decoder, parser, validator và interpreter |
| `corelib` | `0x5000` | `0x2c00` | `0x04b0` | Renderer |
| `appmeta` | `0x8000` | `0x3800` | `0x05c0` | Dữ liệu ban đầu của canvas |
| `.bss` | `0xb000` | — | `0x4f00` | Canvas và các buffer lúc chạy |

Một chi tiết dễ nhầm là `appmeta` có kích thước `0x5c0`, nhưng vòng lặp tại `0x2900` chỉ copy `0x5b0` byte từ RVA `0x8000` sang `0xb000`. Nếu đọc hết section, ta sẽ có thêm đúng một hàng thừa.

## Control flow

### Boot with QEMU

Mình dùng QEMU với OVMF để chạy app trong môi trường UEFI. Các lệnh dưới đây tạo một EFI System Partition dạng thư mục. Thay đường dẫn firmware nếu máy bạn đặt OVMF ở vị trí khác.

```bash
mkdir -p esp/EFI/BOOT
cp dist/BOOTX64.EFI esp/EFI/BOOT/BOOTX64.EFI

qemu-system-x86_64 \
  -machine q35 -cpu max -m 256M -nodefaults \
  -device VGA -display none -net none \
  -drive if=pflash,unit=0,readonly=on,format=raw,file=/usr/share/OVMF/OVMF_CODE_4M.fd \
  -drive if=virtio,format=raw,readonly=on,file=fat:esp \
  -serial stdio -gdb unix:gdb.sock,server=on,wait=off
```

Khi thấy `input>`, giữ nguyên terminal này và mở GDB tại terminal thứ hai trong cùng thư mục. Mình kết nối sau khi OVMF đã load app để có thể đọc địa chỉ thực tế trong RAM.

```gdb
set pagination off
set architecture i386:x86-64
set disassembly-flavor intel
target remote gdb.sock
```

### Finding the image base

Trong lúc chờ nhập, CPU có thể đang chạy code của firmware. Mình tìm return address trỏ về vòng đọc phím của app trên stack. Ở RVA `0x2083` có `call 0x30b0`, nên lệnh kế tiếp ở `0x2088` là một mốc nhận diện tốt.

```gdb
x/160gx $rsp
```

Trong phiên của mình, stack chứa `0x0e3ec088`. Trừ `0x2088` được `0x0e3ea000`. Có thể đối chiếu cả PE header lẫn lệnh sau `call` để tránh chọn nhầm một địa chỉ cũng kết thúc bằng `088`.

```gdb
set $image = 0x0e3ec088 - 0x2088
x/2bx $image
x/3i $image+0x2088
```

```text
0xe3ea000:  0x4d  0x5a
0xe3ec088:  cmp    rax,rbx
0xe3ec08b:  je     0xe3ec080
0xe3ec08d:  test   rax,rax
```

Hãy dùng giá trị `$image` của phiên hiện tại cho các breakpoint bên dưới.

### Following the dispatcher

Entry point dùng một state variable ở `[rsp+0x7c]` và nhiều jump table. Thay vì đọc tuần tự từ đầu đến cuối, mình theo dõi các lệnh `call` và buffer truyền qua chúng. Hai section `appinit` và `corelib` chỉ hiện code tương ứng trong RAM ở thời điểm được gọi. Vì vậy mình đọc disassembly ngay tại từng breakpoint.

```mermaid
flowchart TD
    A["appmeta · 1456 bytes"] --> B["Canvas · RVA 0xb000"]
    C["Base64 input"] --> D["Parser and validator"]
    D --> E["VM interpreter"]
    E --> F["Stroke queue · RVA 0xb5c0"]
    E -->|Mark starting cells| B
    F --> G["Renderer"]
    B --> G
    G --> H["Updated canvas · RVA 0xb000"]
```

| Call site | Target | Quan sát |
|---|---|---|
| `0x2256` | `0x4700` | Nhận chuỗi input, trả về số nét vẽ trong `eax` |
| `0x216f` | `0x5190` | Đọc canvas, danh sách nét vẽ và số nét |
| `0x2174` | Lệnh ngay sau `call` | Canvas đã hoàn tất, có thể dump tại đây |

Thứ tự thực thi là `0x2256 → 0x216f → 0x2174`. Địa chỉ giảm ở bước thứ hai vì dispatcher chuyển sang một basic block nằm trước nó trong file.

## Bytecode VM

### Input format

Để xem parser, đặt `hbreak *($image+0x4700)` rồi `continue` và nhập một dòng ở console. Lúc breakpoint dừng, `rcx` trỏ tới input, `edx` là độ dài, `r8` trỏ tới stroke queue và `r9d` bằng `0x200`, tức sức chứa 512 nét.

Tại `0x4728`, lệnh `test dl, 3` loại độ dài không chia hết cho 4. Các nhánh tiếp theo nhận diện `A–Z`, `a–z`, `0–9`, `+`, `/` và padding `=`. Mỗi ký tự đóng góp 6 bit. Đó là Base64.

Sau bước decode, parser tại `0x4490` đọc một opcode rồi lấy số operand tương ứng. Hai bảng nằm ngay sau code trong `appinit`.

```gdb
x/s $image+0x4924
x/13ub $image+0x49a0
```

```text
kqwzxvnpmbgh}
2 2 2 3 3 3 3 1 2 3 3 3 0
```

Opcode là ký tự ASCII trực tiếp. Với mỗi operand, parser nhận một byte printable từ 33 đến 126 rồi tính `(c + 7) % 94`. Để biểu diễn giá trị `n`, chọn byte duy nhất trong khoảng đó thỏa công thức.

```python
def operand(n):
    return 33 + (n - 7 - 33) % 94
```

Ví dụ, `W` có mã ASCII 87 nên `(87 + 7) % 94 = 0`. Ba byte `kWW` được parse thành `k 0 0`, tức gán 0 cho `R0`. Đây cũng là ba byte đầu khi decode [input.txt](./input.txt).

### Instruction set

VM có 8 register 8-bit. Parser chuẩn hóa mỗi instruction thành 4 byte trong bộ nhớ. Bảng dưới đây chỉ liệt kê các opcode cần cho lời giải. Tên mnemonic do mình đặt dựa trên hành vi của handler.

| Opcode | Mnemonic | Semantics |
|---|---|---|
| `k r n` | `SET` | `R[r] = n` |
| `q r n` | `ADD` | `R[r] += n` |
| `w r n` | `SUB` | `R[r] -= n` |
| `z a b c` | `HLINE` | Hàng `R[a]`, từ cột `R[b]` tới `R[c]` |
| `v a b c` | `VLINE` | Cột `R[a]`, từ hàng `R[b]` tới `R[c]` |
| `m r target` | `DJNZ` | Giảm `R[r]` một đơn vị, nhảy tới `target` nếu kết quả khác 0 |
| `}` | `HALT` | Kết thúc chương trình |

Có hai dạng operand dễ nhầm. Với `k 2 15`, số 15 là immediate. Với `z 0 1 2`, cả ba số đều là register index. Nếu `R0 = 3`, `R1 = 0` và `R2 = 15` thì lệnh này tạo một đường ngang ở hàng 3 từ cột 0 tới cột 15.

Validator tại `0x42d0` giới hạn chương trình ở **64 instruction**, kiểm tra jump target và duyệt control-flow graph để bảo đảm mọi instruction đều reachable từ entry point. `target` là instruction index bắt đầu từ 0. Các instruction có độ dài khác nhau trong input, nên lấy byte offset làm đích nhảy sẽ cho kết quả sai.

## Canvas

### Dimensions and coordinates

Ở RVA `0x5000`, renderer kiểm tra hai tọa độ trước khi cập nhật một ô.

```asm
5003    cmp    edx, 0xf
5006    ja     5061
5008    cmp    r8d, 0x5a
500c    ja     5061
500e    mov    r9d, r8d
5011    shl    r9d, 4
```

`edx` là `x` trong khoảng 0..15. `r8d` là `y` trong khoảng 0..90. Phép dịch trái 4 bit cho ra `16 × y`, sau đó cộng `x` để lấy index. Như vậy canvas có **16 cột và 91 hàng**, vừa đúng `16 × 91 = 1.456 = 0x5b0` byte mà dispatcher đã copy.

Quy ước của mình là `(0, 0)` ở góc trên bên trái, `x` tăng sang phải và `y` tăng xuống dưới. Một nét được mô tả bằng bộ bốn `(op, fixed, start, end)`. Cả hai đầu đều được tính.

### Pass 1 — Mark the starting cells

Đây là chi tiết dễ bỏ sót nhất. Interpreter ở `0x4000` vừa thêm một nét vào queue vừa sửa canvas. Với đường ngang, đoạn code quan trọng nằm ở cuối handler.

```asm
418c    shl    eax, 4
418f    add    eax, ecx
4191    mov    eax, eax
4193    xor    BYTE PTR [rdi+rax], r14b
```

`r14b` là byte thấp của số thứ tự nét vẽ, bắt đầu từ 0. Phần xử lý đường dọc ở `0x40e5` cũng làm tương tự, với vai trò hai tọa độ đảo lại.

```python
for i, (op, fixed, start, end) in enumerate(path):
    x, y = (start, fixed) if op == "z" else (fixed, start)
    canvas[16 * y + x] ^= i & 0xff
```

Ví dụ, đường ngang cuối cùng là nét số 90, bắt đầu tại `(0, 90)`. Đường dọc đầu tiên là nét số 91, cũng bắt đầu tại `(0, 90)`. Trước khi renderer chạy, byte tại đây đã đổi thành `old ^ 90 ^ 91 = old ^ 1`. Nếu chỉ đánh dấu mỗi ô một lần, giá trị ban đầu của renderer sẽ khác.

### Pass 2 — Apply the strokes

Sau khi VM đã tạo xong **toàn bộ** queue, renderer ở `0x5190` mới xử lý các nét theo thứ tự. Mỗi lần đi qua một ô, hàm `0x5000` cộng giá trị của các ô kề trái, phải, trên, dưới rồi XOR byte thấp của tổng vào ô hiện tại.

```python
def visit(canvas, x, y):
    i = 16 * y + x
    total = (
        (canvas[i - 1]  if x > 0  else 0)
        + (canvas[i + 1]  if x < 15 else 0)
        + (canvas[i - 16] if y > 0  else 0)
        + (canvas[i + 16] if y < 90 else 0)
    )
    canvas[i] ^= total & 0xff
```

Mọi cập nhật đều **in-place**. Khi đi từ trái sang phải, ô `(1, 0)` đọc giá trị mới của `(0, 0)`. Đổi hướng sẽ đổi dữ liệu đầu vào của phép cộng. Điều này giải thích vì sao README chỉ rõ cả hướng đi trong từng hàng và cột.

## Traversal

Ba chuyển động dùng chung một canvas. Mình biểu diễn chúng thành một danh sách nét để có thể chạy riêng hai pass vừa phân tích.

| Chuyển động | Thứ tự | Số nét |
|---|---|---:|
| Row sweep | Hàng 0 đến 90, mỗi hàng đi từ `x = 0` tới `15` | 91 |
| Column sweep | Cột 0 đến 15, mỗi cột đi từ `y = 90` tới `0` | 16 |
| Clockwise spiral | Xuất phát lại từ `(0, 0)`, đi phải, xuống, trái, lên rồi thu dần vào trong | 32 |
| **Tổng** | | **139** |

### Spiral boundaries

Mỗi khi vẽ xong một cạnh, mình thu biên tương ứng **trước** khi vẽ cạnh kế tiếp. Vòng ngoài cùng đi qua các đoạn sau.

```text
( 0,  0)  →  (15,  0)     16 ô
(15,  1)  ↓  (15, 90)     90 ô
(14, 90)  ←  ( 0, 90)     15 ô
( 0, 89)  ↑  ( 0,  1)     89 ô
```

Vòng thứ hai bắt đầu tại `(1, 1)`. Cách thu biên này giữ cho mỗi góc chỉ được xử lý một lần trong lượt spiral. Chiều rộng ban đầu là 16 và mỗi vòng lấy đi hai cột, nên có 8 vòng.

```python
def strokes():
    for y in range(91):
        yield "z", y, 0, 15
    for x in range(16):
        yield "v", x, 90, 0

    left, right, top, bottom = 0, 15, 0, 90
    for _ in range(8):
        yield "z", top, left, right
        top += 1
        yield "v", right, top, bottom
        right -= 1
        yield "z", bottom, right, left
        bottom -= 1
        yield "v", left, bottom, top
        left += 1
```

Ở vòng cuối, cạnh dưới đi từ `(7, 83)` tới chính `(7, 83)`. Đoạn chỉ có một ô này vẫn phát sinh một nét, vẫn có số thứ tự và vẫn gọi `visit`. Bỏ nó sẽ làm sai cả nét cuối cùng.

Có thể kiểm tra nhanh hình học của đường đi. Mỗi chuyển động chạm đủ 1.456 ô, nên renderer phải thực hiện `3 × 1.456 = 4.368` lần cập nhật. Con số này khác với số nét trong queue.

## Assembler

Có 139 nét nhưng chương trình VM chỉ được phép chứa 64 instruction. Mình dùng ba vòng lặp với `DJNZ`. Hai vòng đầu lần lượt chạy 91 và 16 lần. Vòng cuối chạy 8 lần, mỗi lần phát ra bốn cạnh.

| Register | Row sweep | Column sweep | Spiral |
|---|---|---|---|
| `R0` | Hàng hiện tại | Cột hiện tại | `top` |
| `R1` | 0 | 0 | `left` |
| `R2` | 15 | 15 | `right` |
| `R3` | 90 | 90 | `bottom` |
| `R4` | 91 lần | 16 lần | 8 lần |

Dưới đây là toàn bộ chương trình ở dạng assembly dễ đọc. Cột trái là instruction index. Ví dụ, `m 4 5` giảm `R4` rồi quay về instruction 5 nếu vẫn còn hàng cần vẽ.

```text
00    k 0 0
01    k 1 0
02    k 2 15
03    k 3 90

04    k 4 91
05    z 0 1 2
06    q 0 1
07    m 4 5

08    k 0 0
09    k 4 16
10    v 0 3 1
11    q 0 1
12    m 4 10

13    k 0 0
14    k 4 8
15    z 0 1 2
16    q 0 1
17    v 2 0 3
18    w 2 1
19    z 3 2 1
20    w 3 1
21    v 1 3 0
22    q 1 1
23    m 4 15
24    }
```

Trong [solve.py](./solve.py), `emit()` ghi opcode dưới dạng ASCII, encode từng operand rồi tăng program counter lên một. Hàm `efi_input()` lưu instruction index của ba label và encode cả chương trình bằng Base64. Kết quả là một dòng duy nhất trong [input.txt](./input.txt).

```text
a1dXa1hXa1lma1pTa1tUeldYWXFXWG1bXGtXV2tbZ3ZXWlhxV1htW2FrV1drW196V1hZcVdYdllXWndZWHpaWVh3Wlh2WFpXcVhYbVtmfQ==
```

## Verification

Quay lại QEMU, mình đặt hardware breakpoint ngay sau lời gọi renderer. Nếu đang dừng ở parser trong lần phân tích trước, hãy bắt đầu lại từ prompt `input>` của một lần boot mới và xác định lại `$image`.

```gdb
hbreak *($image+0x2174)
continue
```

Dán dòng Base64 vào **serial console của QEMU** rồi nhấn Enter. Khi GDB dừng, đọc số nét và lưu đúng `0x5b0` byte của canvas. Địa chỉ cuối của `dump binary memory` là exclusive.

```gdb
x/1dw $rsp+0x50
x/16cb $image+0xb000
dump binary memory canvas.bin $image+0xb000 $image+0xb5b0
detach
```

Trong lần chạy của mình, số nét tại `[rsp+0x50]` là `139`. Bên dưới là cách đối chiếu bản dump với Python từ thư mục chứa solver.

```python
from pathlib import Path
from solve import paint, render

actual = Path("canvas.bin").read_bytes()
expected = paint()
print(len(actual), len(expected), actual == expected)
print("\n".join(render(actual)))
```

```text
1456 1456 True
```

Cả 1.456 byte đều trùng nhau trước khi render. So sánh ở đây chặt hơn so sánh hai hình vì nhiều ký tự khác nhau sẽ được quy về cùng một màu.

## Flag

Serial console chỉ in `the art is on the canvas`. **Flag nằm trong canvas tại RVA `0xb000` sau khi renderer trả về.** Mình đọc 16 byte đầu tiên của buffer trong GDB và thấy hàng sau.

```text
@BMW$&MB@B$@$@',
```

Trong toàn bộ buffer có 12 ký tự khác nhau. Sáu ký tự `@$&BMW` tạo nét đậm. Sáu ký tự còn lại là các dấu câu mảnh. Khi thay nhóm đậm bằng `#` và nhóm còn lại bằng khoảng trắng, hàng đầu tiên trở thành 14 dấu `#` liên tiếp. Sáu hàng đầu ghép thành chữ **F**.

```text
##############
##
##########
##
##
##
```

Mở [canvas.txt](./canvas.txt) và đọc tiếp từ trên xuống sẽ thấy 12 ký tự, ngăn cách bằng hàng trống. Để dễ đọc trên GitHub, mình tách theo các hàng trống rồi xếp thành ba dòng, giữ nguyên hướng của từng chữ.

```text
                                                                              ######
                                                                            ###
                                                                            ###
##############                                          ############        ##
##                ##                  ##########       ##          ##      ###
##########        ##                 ####      ####    ##                 ###
##                ##                 ##############    ##      #######   ###
##                ##                 ####      ####    ##          ##     ###
##                ##############     ####      ####     ############       ###
                                                                            ##
                                                                            ###
                                                                            ###
                                                                              ######

  ############      ##########      ######      ####
 ##          ##    ####      ####   ########    ####
 ##                ##############   #### ####   ####
 ##                ####      ####   ####    ########
 ##          ##    ####      ####   ####        ####
  ############

                                                          ######
                                                              ###
                                                              ###
                                                                ##
####        ####    ##########        ############            ###
####        ####   ####      ####    ##                          ###
 ####       ####   ##############     ############                ###
  ####    ####     ####      ####                ##              ###
    ########       ####      ####     ############            ###
                                                                ##
                                                              ###
                                                              ###
                                                          ######
```

Hình cho thấy cả prefix, hai dấu ngoặc và sáu chữ `CANVAS`. Cách viết hoa cũng khớp với `FLAG{...}` trong README.

```text
FLAG{CANVAS}
```

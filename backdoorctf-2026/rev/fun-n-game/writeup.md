# fun-n-game — Vì sao quân 00 ghi được 5 điểm?

#BackdoorCTF2026 #Rev #AArch64 #ptrace #Bytecode-VM #Domino

## Challenge

Đề cung cấp một binary AArch64 tên `challenge`. Chương trình cho tối đa 10 lượt để đoán mã Mastermind gồm bốn chữ số từ 0 đến 6, sau đó yêu cầu chơi hết ba bộ domino, mỗi bộ sáu quân. Mục tiêu là chọn đúng nước đi và lời gọi điểm để vượt kiểm tra cuối cùng và lấy flag.

**File đề gốc:** `challenge` — ELF AArch64 tĩnh, đã strip.

**File lời giải trong repo:** `solve.py` tìm chuỗi nước đi; `input.txt` chứa input hoàn chỉnh. Đây là file bổ sung cho writeup, không nằm trong gói đề gốc.

Ở ván domino thứ hai, mình vừa gọi `5` sau khi đặt quân `40`. Quân tiếp theo là `00`. Nó không thêm một chấm nào lên bàn. Cả hai đầu bàn vẫn giữ nguyên, nhưng mình phải gọi `5` **thêm một lần nữa**.

Trước đó, mình từng chơi hết cả 18 quân mà vẫn nhận được `checksum mismatch`. Hóa ra trò chơi còn đếm số lần người chơi gọi đúng điểm. Chỉ cần đổi thời điểm đặt quân `00`, ta có thể mất một lượt ghi điểm dù kết thúc với cùng số chấm trên bàn.

Mã Mastermind quyết định ba bộ domino được chia. Muốn tìm thứ tự đặt quân, mình phải ghép luật chơi từ hai nơi. **Stage** chạy một bytecode VM để kiểm tra cách nối quân. **Wrapper** giữ danh sách quân, chấm điểm và quyết định kết quả cuối cùng.

[Challenge](#challenge) · [Quick start](#quick-start) · [ELF analysis](#elf-analysis) · [Mastermind](#mastermind) · [Domino shuffle](#domino-shuffle) · [Bytecode VM](#bytecode-vm) · [Scoring](#scoring) · [DFS](#depth-first-search) · [Winning moves](#winning-moves) · [QEMU and GDB](#qemu-and-gdb) · [Flag](#flag)

## Quick start

[solve.py](./solve.py) tìm nước đi từ ba bộ quân đã khôi phục và chỉ dùng các module có sẵn trong Python 3. Binary `challenge` thuộc gói đề gốc và không được chép vào repo này; đặt nó cạnh `solve.py` để chạy input trên chương trình thật.

```bash
python3 solve.py > moves.txt
```

Trên **Linux AArch64 có hỗ trợ `ptrace`**, chuyển nội dung `moves.txt` vào `stdin` của binary gốc. Nếu dùng máy x86-64, xem phần [QEMU and GDB](#qemu-and-gdb) để dựng môi trường tương đương bằng QEMU full-system emulation.

```bash
./challenge < moves.txt
```

[input.txt](./input.txt) lưu sẵn 55 dòng đã dùng để giải bài. Dòng đầu là mã Mastermind. Mỗi lượt trong 18 lượt tiếp theo có ba dòng riêng cho `end`, `tile` và `call`. Các quân như `03` và `00` cần giữ đủ hai chữ số.

## ELF analysis

```console
$ file challenge
challenge: ELF 64-bit LSB executable, ARM aarch64, version 1 (GNU/Linux), statically linked, BuildID[sha1]=32975e6a01f926cecd708421800144e6ecfed0ad, for GNU/Linux 3.7.0, stripped
```

Khi mình chạy `challenge` bằng `qemu-aarch64` (user-mode emulation), chương trình báo `ptrace unavailable`. Trong log của `strace`, có một lệnh `write` ghi hơn 4 MB vào file descriptor 3 ngay trước khi chương trình thoát.

```bash
strace -f -e trace=write -e write=3 -s 64 -o trace.log qemu-aarch64 ./challenge
```

Đây là phần đáng chú ý trong `trace.log`, đã rút gọn đối số của `write`.

```text
write(3, "\177ELF"..., 4082304) = 4082304
 | 000000  7f 45 4c 46 02 01 01 03  00 00 00 00 00 00 00 00  .ELF............ |
 | 000010  02 00 b7 00 01 00 00 00  80 1a 40 00 00 00 00 00  ..........@..... |
```

Bốn byte `7f 45 4c 46` là ELF magic. File `challenge` đóng vai trò wrapper và ghi một ELF thứ hai (stage) vào `memfd`. Cả hai đều là AArch64 executable, statically linked và stripped. Mình dùng `wrapper:0x…` và `stage:0x…` để phân biệt **virtual address** trong từng ELF. Khi đọc trực tiếp từ file, mình ghi rõ **file offset**.

### Stage extraction

Ở lần chạy này, wrapper ghi toàn bộ ELF trong một lần. Nếu file descriptor khác 3, đổi `-e write=3` theo dòng `write` có ELF magic rồi lấy lại log. Script dưới đây đọc 16 byte trên mỗi dòng hexdump.

```python
from pathlib import Path

size = 4_082_304
image = bytearray()

with open("trace.log", encoding="ascii", errors="replace") as log:
    for line in log:
        fields = line.split()
        if len(fields) < 18 or fields[0] != "|":
            continue
        if int(fields[1], 16) != len(image):
            continue
        block = bytes.fromhex(" ".join(fields[2:18]))
        if not image and not block.startswith(b"\x7fELF"):
            continue
        image.extend(block)
        if len(image) == size:
            break

if len(image) != size:
    raise ValueError(f"Thiếu dữ liệu ELF, mới đọc được {len(image)} byte")
Path("stage").write_bytes(image)
```

| File | Số byte | SHA-256 |
|---|---:|---|
| `challenge` | 8.145.544 | `5c1a96e2b78a671252ab4b9cf1a9ac2333955f2a6bb20e84783dfcda3767e0b0` |
| `stage` | 4.082.304 | `c6ef5016c2f40f291586a383d311cfd98128ea6865ab2f5cb5e3340f1b9086a3` |

### Fallback path

Chạy riêng stage cho phép giải Mastermind bằng `3204`. Đi hết nhánh này lại thấy `not_the_flag{untraced_fallback_path}`. Khi chạy wrapper bằng `qemu-system-aarch64`, cùng mã `3204` chỉ cho `exact 1  partial 1`. Mình quay lại xem wrapper (parent process) làm gì sau khi khởi chạy stage (child process).

### IPC via ptrace

Sau khi trích stage, mình dùng radare2 để đối chiếu cách hai ELF xử lý cùng một yêu cầu.

```bash
r2 -q -c 'pd 17 @ 0x4027d0' stage
r2 -q -c 'pd 56 @ 0x402cac' challenge
```

Tại `stage:0x4027d0`, stage ghi `0x5452415032303236` vào đầu request buffer, đặt trường `+0x58` về 0 rồi thực thi `brk #0`. Ngay sau đó, stage đọc lại trường này và so sánh với `0x4150504c49454433`. Mình tìm thấy đúng hai hằng đó ở `wrapper:0x402cac` và `wrapper:0x402d40`. Đây là cơ chế **inter-process communication (IPC)** của trò chơi.

```mermaid
sequenceDiagram
    participant S as Stage (child process)
    participant W as Wrapper (parent process)
    S->>S: Prepare request buffer
    S->>W: BRK triggers SIGTRAP
    W->>W: Read request and update game state
    W-->>S: Write response and resume child
    S->>S: Read response
```

Wrapper dùng `ptrace` để đọc request và trả kết quả cho stage. Lần theo phần dispatch từ `wrapper:0x402cc8`, mình xác định được năm loại request liên quan đến lời giải.

| Request ID | Wrapper handler | Vai trò |
|---:|---|---|
| 1 | `0x402db8` | Chấm một lượt đoán Mastermind |
| 2 | `0x403020` | Bắt đầu ván domino và chia quân |
| 3 | `0x402cec` | Cập nhật trạng thái sau một lượt |
| 4 | `0x4031ac` | Xử lý VM callback để kiểm quân và chấm `call` |
| 5 | `0x402e60` | Tổng kết sau ba ván |

Mình bắt đầu với request `1` vì kết quả của Mastermind được dùng ngay trong hàm chia quân.

## Mastermind

Mỗi vị trí nhận một chữ số từ `0` đến `6` và có thể lặp, nên ban đầu có `7⁴ = 2.401` mã. Chương trình cho tối đa 10 lượt đoán. Sau mỗi lượt, mình giữ lại các mã cho cùng cặp phản hồi với chương trình.

- `exact` đếm số vị trí có chữ số đúng.
- `partial` đếm số chữ số đúng nhưng sai vị trí, mỗi bản sao chỉ được dùng một lần.

Ví dụ, khi đoán `2244` với đáp án `5245`, hai vị trí khớp là vị trí 2 (chữ số `2`) và vị trí 3 (chữ số `4`). Trong đáp án không còn bản sao nào của hai chữ số đó để tính thêm `partial`. Dùng phép giao của hai `Counter` giúp xử lý đúng quy tắc này.

```python
from collections import Counter
from itertools import product

def feedback(guess, code):
    exact = sum(a == b for a, b in zip(guess, code))
    common = sum((Counter(guess) & Counter(code)).values())
    return exact, common - exact

candidates = ["".join(p) for p in product("0123456", repeat=4)]
history = [
    ("3204", (1, 1)),
    ("1205", (2, 0)),
    ("1036", (0, 0)),
    ("2244", (2, 0)),
]

for guess, result in history:
    candidates = [c for c in candidates if feedback(guess, c) == result]
    print(guess, len(candidates))

print(candidates)
```

Để chọn lượt đoán tiếp theo, mình dùng chiến lược **minimax**. Với mỗi mã định đoán, mình nhóm các ứng viên theo cặp phản hồi mà mã đó sẽ tạo ra. Kích thước nhóm lớn nhất cho biết trong trường hợp xấu nhất còn lại bao nhiêu ứng viên. Mình chọn mã làm con số đó nhỏ nhất. Một mã đã bị loại vẫn có thể là câu hỏi tốt nếu nó chia đều các ứng viên còn lại.

| Lượt | Đoán | `exact` | `partial` | Số mã còn lại |
|---:|:---:|---:|---:|---:|
| 1 | `3204` | 1 | 1 | 432 |
| 2 | `1205` | 2 | 0 | 40 |
| 3 | `1036` | 0 | 0 | 5 |
| 4 | `2244` | 2 | 0 | 1 |
| 5 | `5245` | 4 | 0 | 1 |

Sau lượt thứ ba chỉ còn `2245`, `4225`, `4245`, `4255` và `5245`. Câu hỏi `2244` phân biệt được mã cuối cùng. Khi chạy lại từ đầu, mình nhập thẳng `5245` và nhận được màn hình sau.

```text
guess 1/10>   exact 4  partial 0
  solved in 1
table 0d309bfaca3562de67440a8409425136
6 tiles, face down
end (l/r)>
```

## Domino shuffle

Khi nhận request `2`, wrapper gọi hàm `0x4037f0` tại `0x403074`. Hàm này trả về 14 byte qua `x0` và `x1`. Wrapper lưu chúng từ `state + 0x84` đến `state + 0x91`. Vòng lặp tại `0x40311c` lại bắt đầu ở `+0x86`, đi từng cặp byte. Hai byte bị bỏ qua chính là hai đầu của quân đã đặt sẵn trên bàn.

Hàm chia quân dựng đủ 28 cặp `(a, b)` với `0 ≤ a ≤ b ≤ 6` theo thứ tự `00, 01, …, 06, 11, …, 66`. Wrapper áp dụng **Fisher–Yates shuffle**, lấy bảy quân đầu rồi quyết định chiều của quân mở bàn.

### Reconstructing the deal

Mỗi ván dùng một seed dài 32 byte. Ba seed nằm liên tiếp trong wrapper, bắt đầu tại virtual address `0x694018`. Từ `readelf -lW challenge`, mình thấy segment `PT_LOAD` đầu tiên có virtual address `0x400000` và file offset `0`. Vậy file offset của seed đầu tiên là `0x694018 - 0x400000 = 0x294018`.

Từ lệnh `mov w2, #0x50` ở `0x403850`, mình lần theo cách wrapper tạo input cho HMAC-SHA256. Hai byte đầu là `50 00` ở hệ hex. Theo sau là bốn chữ số Mastermind ở dạng số, chỉ số ván từ 1 đến 3 và counter 32 bit little-endian. Chẳng hạn, ở ván 1 với counter bằng 0, input là `50 00 05 02 04 05 01 00 00 00 00`.

Hàm sinh hai khối HMAC-SHA256. Để chia quân, chỉ cần khối đầu tiên, với counter bằng 0. Vòng lặp Fisher–Yates dùng 27 byte đầu. Lệnh đọc `[sp, #0xfb]` lấy byte thứ 28 vì vùng dữ liệu bắt đầu ở `sp + 0xe0`.

```python
from itertools import combinations_with_replacement
from pathlib import Path
import hmac

game = Path("challenge").read_bytes()

def deal(hand):
    offset = 0x294018 + 32 * (hand - 1)
    seed = game[offset:offset + 32]
    msg = b"P\x00" + bytes([5, 2, 4, 5, hand]) + (0).to_bytes(4, "little")
    rnd = hmac.digest(seed, msg, "sha256")

    tiles = list(combinations_with_replacement(range(7), 2))
    for i in range(27, 0, -1):
        j = rnd[27 - i] % (i + 1)
        tiles[i], tiles[j] = tiles[j], tiles[i]

    if rnd[27] & 1:
        tiles[0] = tiles[0][::-1]
    return " ".join(f"{a}{b}" for a, b in tiles[:7])

for hand in range(1, 4):
    print(deal(hand))
```

| Ván | Trái → phải lúc mở bàn | Sáu quân còn lại | Tổng chấm ban đầu |
|---:|:---:|---|---:|
| 1 | `5 → 1` | `02 05 03 66 26 01` | 6 |
| 2 | `2 → 1` | `13 24 15 00 04 35` | 3 |
| 3 | `3 → 0` | `02 36 16 12 14 11` | 3 |

Đây là nguồn của hằng `HANDS` trong [solve.py](./solve.py). Có thể quan sát cùng dữ liệu ngay sau khi wrapper ghi xong 14 byte, tại `0x4030e8`, bằng lệnh GDB `x/14ub $x27+0x84`.

## Bytecode VM

Lần đầu mình nhập `r 50` ở ván 1, chương trình vẫn in một chuỗi hex rồi hỏi nước tiếp theo. Sau 18 lượt nó báo `hand not played out`. Để biết nước nào bị loại, mình lần ngược từ lệnh đọc `accepted_count` ở `stage:0x405eb0`. Đây là tên mình đặt cho biến đếm số nước hợp lệ.

```asm
0x404760    ldrh  w0, [sp, #0xb0]
0x404764    stp   q0, q1, [x24]
0x404768    cbnz  w0, 0x404778
0x40476c    ldr   w0, [x21, #0x2ec]
0x404770    add   w0, w0, #1
0x404774    str   w0, [x21, #0x2ec]
```

Nếu `status` tại `sp + 0xb0` khác 0, `cbnz` nhảy qua ba lệnh tăng `accepted_count`. Vì vậy, một prompt mới chỉ cho biết chương trình đã đọc xong input của lượt trước.

### VM registers

Tại `stage:0x4040a8`, stage gọi bytecode interpreter ở `0x4059b0`. Khi vào hàm, `x0` trỏ tới opcode map, `x1` trỏ tới bytecode dài `0x4a` (74) byte và `x3` trỏ tới register file của VM. Mỗi phần tử trong đó rộng 16 bit. Bốn lệnh `strh` từ `0x4059c0` đến `0x4059cc` cho biết interpreter lưu từng trường của input ở đâu.

| VM register | Nội dung | Nguồn |
|---|---|---|
| `R0`, `R1` | Đầu trái và đầu phải | Game state |
| `R2` | Tổng số chấm của ván hiện tại | Game state |
| `R3`, `R4` | Chữ số thứ nhất và thứ hai của quân | `w5`, `w6` |
| `R5` | `status` của nước đi | VM và wrapper |
| `R6` | Giá trị trả về của callback `0x1d` | Wrapper |
| `R7` | Số `call` vừa nhập | `w7` |
| `R8` | Đầu bàn, 0 là trái và 1 là phải | `w4` |

### Opcode dispatch

Tại `0x405a18`, VM đọc một byte từ chương trình rồi tra opcode map. Chẳng hạn, ở lượt đầu, `67 08` là `PUSH R8`. VM tra `0x67` để lấy opcode `2` rồi đọc trực tiếp `0x08` làm operand. Nếu áp dụng opcode map cho mọi byte, ta sẽ làm sai cả register index lẫn jump target.

Từ jump table ở `0x6981c4`, mình lần tới handler của từng opcode. Hai handler cuối trong bảng chuyển quyền xử lý về wrapper.

| Byte ở lượt đầu | Opcode sau khi tra bảng | Địa chỉ trong stage | Thao tác |
|---|---:|---|---|
| `67 08` | 2 | `0x405bd4` | Đẩy `R8` lên stack |
| `60 0a 00` | 24 | `0x405a74` | Nếu giá trị lấy khỏi stack khác 0 thì nhảy đến offset 10 |
| `eb` | 28 | `0x405cb4` | Gửi hai nửa quân tới wrapper qua mã `0x1c` |
| `c8` | 29 | `0x405c70` | Gửi `call` tới wrapper qua mã `0x1d` |

### Disassembly

Đây là disassembly của 74 byte ở lượt đầu. Cột trái ghi offset theo hệ thập phân. Mình đặt tên cho các instruction theo chức năng của từng handler. `HOST` gửi request `4` tới wrapper.

```text
00   PUSH R8
02   JNZ  10
05   PUSH R0
07   JMP  12
10   PUSH R1
12   PUSH R3
14   EQ
15   JZ   63
18   PUSH R3
20   PUSH R4
22   HOST 0x1c
23   DUP
24   STORE R5
26   JNZ  68
29   PUSH R2
31   PUSH R3
33   ADD
34   PUSH R4
36   ADD
37   STORE R2
39   PUSH R8
41   JNZ  51
44   PUSH R4
46   STORE R0
48   JMP  55
51   PUSH R4
53   STORE R1
55   PUSH R7
57   HOST 0x1d
58   STORE R6
60   JMP  73
63   PUSH 1
66   STORE R5
68   PUSH 0
71   STORE R6
73   END
```

Handler `END` tại `stage:0x405c24` ghi lần lượt `R5, R0, R1, R2, R6` vào output buffer. Đọc năm giá trị 16 bit liên tiếp từ `sp + 0xb0` ở breakpoint `0x404768` sẽ cho biết `status`, hai đầu bàn, tổng chấm và kết quả của callback.

### Tile validation

VM chọn đầu trái hoặc phải theo `R8`, rồi so sánh giá trị đó với **chữ số đầu tiên** của quân. Chữ số thứ hai trở thành đầu mới. Quy tắc này áp dụng cho cả hai phía.

```text
Bàn ban đầu                       [5|1]
Đặt l 50                    [0|5] [5|1]         hai đầu mới là 0 và 1
Đặt r 10 từ bàn ban đầu           [5|1] [1|0]   hai đầu mới là 5 và 0
```

Vậy `r 50` bị loại ngay ở phép so sánh vì đầu phải là `1`. Với `l 50`, VM đi tiếp tới `HOST 0x1c`. Tại `wrapper:0x4034c0`, wrapper chuẩn hóa hai chữ số thành chỉ số `7 × min(a,b) + max(a,b)` rồi tra hai bảng, một bảng đánh dấu quân được chia và một bảng đánh dấu quân đã dùng. Hai cách viết `05` và `50` cùng trỏ tới một quân trong tay, nhưng hướng nhập vẫn do đầu bàn quyết định.

Khi đã biết cách nối quân, mình chơi được cả ba ván và gặp thông báo mới.

```text
checksum mismatch
```

Lúc này `accepted_count` đã đạt 18. Mình quay lại offset 57 của bytecode. Tại đây, VM gọi `HOST 0x1d` ngay sau khi cập nhật hai đầu bàn và tổng chấm.

## Scoring

`HOST 0x1d` nhận `R7` (giá trị `call`) làm argument duy nhất. Tại `wrapper:0x4031cc`, wrapper gọi hàm `0x403ef0`. Mình theo dõi các field mà hàm này đọc và ghi trong game state để phân biệt tổng chấm trên bàn, tổng điểm và số lần ghi điểm.

| Offset trong wrapper | Kích thước | Ý nghĩa | Nơi cập nhật |
|---|---:|---|---|
| `+0xf4` | 16 bit | Tổng chấm của ván hiện tại | `0x403194`, `0x403574` |
| `+0x118` | 16 bit | Tổng điểm đã ghi qua các ván | `0x404188` |
| `+0x11a` | 8 bit | Lượt vừa rồi có ghi điểm hay không | `0x40405c`, `0x404190` |
| `+0x11c` | 32 bit | Số lượt ghi điểm qua các ván | `0x404194` |
| `+0x120` | 32 bit | Số quân hợp lệ mà wrapper đã nhận | `0x40357c` |

Ở đầu mỗi ván, `+0xf4` nhận tổng hai nửa của quân mở bàn. Mỗi nước hợp lệ cộng thêm cả hai nửa của quân vừa đặt. Như vậy, những chấm đã bị che ở giữa chuỗi vẫn được tính.

### Division by a constant

Trong disassembly, đoạn đầu so sánh 16 bit thấp của một tích với `0x3333`. Đoạn sau nhân với `0xcccccccd` rồi dịch phải 34 bit. Mình đã lược bỏ các lệnh lưu game state xen giữa hai phép tính.

```asm
0x404030    ldrh  w2, [x19, #0xf4]
0x404034    mov   w0, #-0x3333
0x40403c    mov   w4, #0x3333
0x404048    mul   w0, w2, w0
0x40404c    cmp   w4, w0, uxth
0x404050    b.lo  0x40405c
0x404054    cmp   w2, #4
0x404058    b.hi  0x404164

0x404164    mov   w0, #0xcccd
0x404168    movk  w0, #0xcccc, lsl #16
0x40416c    umull x2, w2, w0
0x404170    lsr   x4, x2, #34
0x404174    cmp   x1, x2, lsr #34
0x404178    b.ne  0x40405c
```

`uxth` chỉ giữ 16 bit thấp. Trong 16 bit, `-0x3333` chính là `0xcccd` và `5 × 0xcccd = 4 × 65536 + 1`. Nếu tổng bằng `5q`, phần thấp của tích sẽ là `q`. Mọi thương khả dĩ đều nằm trong khoảng từ 0 tới `⌊65535/5⌋ = 0x3333`. Ngược lại, nhân một giá trị trong khoảng này với 5 luôn cho một bội của 5 vừa đủ 16 bit. Đó là lý do phép so sánh đầu tiên nhận diện được các tổng chia hết cho 5.

Lệnh `cmp w2, #4` loại trường hợp tổng bằng 0. Phần `umull` và `lsr` tính thương nguyên để so sánh với `call`. Đoạn Python dưới đây gộp bước cập nhật tổng chấm và bước gọi điểm của một nước hợp lệ.

```python
total += a + b
if total >= 5 and total % 5 == 0 and call == total // 5:
    points += total // 5
    hits += 1
```

Điểm quyết định nằm ở bước tổng kết. Sau khi xác nhận đã có `0x12` quân hợp lệ, wrapper thực hiện đoạn sau.

```asm
0x403008    ldr   w2, [x2, #0x11c]
0x40300c    mov   w1, #8
0x403010    mov   w0, #10
0x403014    cmp   w2, #9
0x403018    csel  w27, w1, w0, ne
```

Lệnh `ldr` đọc `hits` ở `+0x11c` vào `w2`. Giá trị `9` trong `cmp` vì thế là **số lượt ghi điểm cần đạt**. Wrapper lưu tổng điểm `points` riêng ở `+0x118`. Khi `hits == 9`, lệnh `csel` chọn giá trị 10 cho bước tổng kết. Mọi số lượt khác đều dẫn tới giá trị 8.

### Double blank

Quay lại quân `00` (*double blank*) ở đầu bài. Sau ba nước `r 13`, `r 35` và `l 24` của ván 2, tổng chấm là `3 + 4 + 8 + 6 = 21`. Hai đầu bàn là `4` và `5`.

| Nước tiếp theo | Hai đầu sau khi đặt | Tổng chấm | `call` | Điểm tăng | Lượt ghi điểm tăng |
|---|:---:|---:|---:|---:|---:|
| `l 40` | `0 → 5` | 25 | 5 | 5 | 1 |
| `l 00` | `0 → 5` | 25 | 5 | 5 | 1 |
| `r 51` | `0 → 1` | 31 | 0 | 0 | 0 |

Nếu đổi chỗ hai nước cuối, `r 51` đưa tổng lên 31 trước khi đặt `00`. Ta vẫn dùng hết quân và kết thúc với hai đầu `0 → 1`, nhưng mất một lượt ghi điểm. Đây là lý do phải giữ cả thứ tự của các nước đi.

Ở lượt không thể ghi điểm, mình chọn `call = 0`. Phép so sánh trong hàm chấm điểm chỉ cho thấy lượt đó không tăng `hits`. Giá trị `call` còn được đưa vào dữ liệu của lượt chơi, nên không thể từ đó kết luận mọi số nhập vào đều tương đương. Chuỗi dùng số 0 đã được chương trình gốc chấp nhận.

## Depth-first search

Mình dùng **depth-first search (DFS)**. Mỗi state lưu hai đầu bàn, các quân còn lại, tổng chấm và lịch sử nước đi. Với mỗi quân, mình thử cả hai đầu bàn. Nếu một nửa quân khớp đầu đã chọn, nửa kia được tính bằng `sum(tile) - end`. Công thức này dùng được cả với quân đôi như `66` và `00`.

Trong [solve.py](./solve.py), `plays` là một recursive generator. Hàm chỉ `yield` khi đã dùng hết sáu quân. Nếu vẫn còn quân mà không nối được vào đầu nào, nhánh đó dừng.

```python
def plays(ends, remaining, total, history=()):
    if not remaining:
        yield history
        return

    for i, tile in enumerate(remaining):
        for side, end in enumerate(ends):
            if end not in tile:
                continue

            outer = sum(tile) - end
            updated = list(ends)
            updated[side] = outer
            pips = total + sum(tile)
            call = pips // 5 if pips % 5 == 0 else 0
            move = ("lr"[side], f"{end}{outer}", call)
            rest = remaining[:i] + remaining[i + 1:]
            yield from plays(updated, rest, pips, history + (move,))
```

Với một thứ tự đã định, ta đạt số lượt ghi điểm cao nhất của thứ tự đó bằng cách gọi đúng ở mọi cơ hội. `hits` trong solver đếm số `call` dương do chính quy tắc này sinh ra. Có thể dùng lại hàm `plays` để đếm các đường đi theo số cơ hội ghi điểm.

```python
from collections import Counter
from solve import HANDS, plays, hits

for hand in HANDS:
    opening, *rest = [tuple(map(int, t)) for t in hand.split()]
    dist = Counter(hits(p) for p in plays(opening, rest, sum(opening)))
    print(sum(dist.values()), [dist[n] for n in range(4)])
```

Mỗi ô dưới đây là số cách chơi hết một ván, có phân biệt việc đặt bên trái hay bên phải.

| Ván | 0 cơ hội | 1 cơ hội | 2 cơ hội | 3 cơ hội | Tổng số cách |
|---:|---:|---:|---:|---:|---:|
| 1 | 10 | 14 | 5 | **1** | 30 |
| 2 | 10 | 23 | 6 | **1** | 40 |
| 3 | 35 | 31 | 3 | **1** | 70 |

Mỗi ván có tối đa 3 cơ hội. Nếu bỏ lỡ một lần ở bất kỳ ván nào, ván đó chỉ còn tối đa 2 lượt ghi điểm. Hai ván kia đóng góp tối đa 6 lượt nữa, đưa tổng lên nhiều nhất là 8. Muốn đạt 9, ta bắt buộc phải đạt `3 + 3 + 3`.

Mỗi hàng chỉ có **một** đường đi đạt 3 cơ hội. Vì vậy, có thể giải độc lập từng ván bằng `max(..., key=hits)`. Chỉ cần xét `30 + 40 + 70 = 140` đường đi hoàn chỉnh thay vì ghép thành `30 × 40 × 70 = 84.000` tổ hợp. Tính duy nhất ở đây áp dụng cho thứ tự quân và đầu bàn được chọn.

## Winning moves

Đọc từng cột từ trên xuống, bắt đầu ở ván 1. Mỗi ô ghi `end tile call`, tương ứng với ba dòng input. Cột `Σ` ghi tổng chấm sau nước đi. Các giá trị in đậm đánh dấu lượt ghi điểm.

| Lượt | Ván 1 · mở `51` | Σ | Ván 2 · mở `21` | Σ | Ván 3 · mở `30` | Σ |
|---:|:---:|---:|:---:|---:|:---:|---:|
| 1 | `r 10 0` | 7 | `r 13 0` | 7 | `r 02 1` | **5** |
| 2 | `r 03 2` | **10** | `r 35 3` | **15** | `r 21 0` | 8 |
| 3 | `l 50 3` | **15** | `l 24 0` | 21 | `r 11 2` | **10** |
| 4 | `l 02 0` | 17 | `l 40 5` | **25** | `r 14 3` | **15** |
| 5 | `l 26 5` | **25** | `l 00 5` | **25** | `l 36 0` | 24 |
| 6 | `l 66 0` | 37 | `r 51 0` | 31 | `l 61 0` | 31 |

Ba ván lần lượt ghi 10, 13 và 6 điểm. Kết quả là **18 quân hợp lệ, 9 lượt ghi điểm và 29 điểm**.

## QEMU and GDB

### Full-system emulation

Mình chạy `qemu-system-aarch64` trên host x86-64 với machine type `virt` và nhập các lượt qua serial console của guest. Để chạy lại, có thể đưa [input.txt](./input.txt) vào initramfs và chuyển file này vào `stdin` của `challenge` ngay khi guest khởi động.

Chuẩn bị các file sau trong cùng thư mục. `Image` là Linux kernel arm64 có hỗ trợ initramfs, PL011 serial console và `ptrace`. `busybox-arm64` là bản BusyBox statically linked cho arm64, có hai applet `sh` và `mount`.

```text
.
├── Image
├── busybox-arm64
├── challenge
└── input.txt
```

Trên host, tạo initramfs bằng Bash, `cpio` và `gzip`.

```bash
mkdir -p rootfs/{bin,proc,sys,dev,tmp}
install -m 755 busybox-arm64 rootfs/bin/busybox
install -m 755 challenge rootfs/challenge
install -m 644 input.txt rootfs/input.txt

cat > rootfs/init <<'EOF'
#!/bin/busybox sh
/bin/busybox mount -t proc proc /proc
/bin/busybox mount -t sysfs sys /sys
/bin/busybox mount -t devtmpfs dev /dev
/challenge < /input.txt
exec /bin/busybox sh
EOF

chmod +x rootfs/init
(
    cd rootfs || exit 1
    find . -print0 | cpio --null -o --format=newc --owner=0:0
) | gzip -9 > initramfs.cpio.gz
```

Khởi động guest và theo dõi output trên serial console.

```bash
qemu-system-aarch64 \
    -machine virt -cpu cortex-a57 -m 512M \
    -nographic -no-reboot \
    -kernel Image -initrd initramfs.cpio.gz \
    -append 'console=ttyAMA0 rdinit=/init loglevel=4'
```

Sau khi chương trình thoát, shell của BusyBox vẫn mở. Dùng `Ctrl+A` rồi `X` để thoát QEMU.

### Remote debugging

Để theo dõi từng nước đi, thêm `-S -gdb tcp:127.0.0.1:1234` vào lệnh QEMU. Mở `gdb-multiarch` ở terminal khác và kết nối tới GDB stub của QEMU. Với cách này, wrapper vẫn dùng được `ptrace` để theo dõi stage trong guest.

```gdb
set pagination off
set architecture aarch64
target remote 127.0.0.1:1234
hbreak *0x404768
commands
  silent
  set $out = (unsigned short *)($sp + 0xb0)
  printf "status=%u left=%u right=%u ", $out[0], $out[1], $out[2]
  printf "total=%u accepted_before=%u\n", $out[3], *(unsigned int *)($x21 + 0x2ec)
  continue
end
continue
```

Breakpoint này nằm ngay trước `cbnz`. Với chuỗi thắng, lượt đầu kết thúc với hai đầu `5` và `0`, tổng chấm là `7`. `accepted_before` lúc ấy vẫn là `0`. Ở lượt cuối, giá trị trước khi tăng là `17`.

Nếu cần xem opcode, dừng tại `stage:0x4059b0` ở lượt đầu rồi đọc `x/74bx $x1`, `x/256ub $x0` và `x/3uh $x3`. Ba lệnh này lần lượt hiển thị bytecode, opcode map và giá trị của `R0`, `R1`, `R2`. Vì hai ELF có nhiều virtual address trùng nhau, hãy đối chiếu lệnh tại `$pc` với disassembly của đúng ELF khi đặt breakpoint qua QEMU.

## Flag

**Flag xuất hiện trên `stdout` của stage sau lượt domino thứ 18.** Trong lần giải thành công, mình chạy `/challenge` trên serial console của QEMU và nhập `5245` ngay ở lượt đoán đầu tiên. Mình nhập tiếp 18 nước trong bảng [Winning moves](#winning-moves) theo thứ tự từng ván. [input.txt](./input.txt) lưu lại đúng chuỗi đó.

Nước cuối là `l 61 0`. Trước nước này, hai đầu bàn là `6` và `4`, tổng chấm là `24`. Quân `61` khớp đầu trái và đưa tổng lên `24 + 6 + 1 = 31`. Vì 31 không chia hết cho 5, mình nhập `call = 0`. Lượt này đưa `accepted_count` từ 17 lên 18, còn `hits` giữ nguyên ở 9.

Mình lần theo ba vị trí trong stage để xác định chính xác lúc flag được in ra.

| Virtual address | Điều xảy ra trong lần chạy thành công |
|---|---|
| `0x405eb0` | Stage đọc `accepted_count`. Giá trị `0x12` cho phép đi tiếp tới bước tổng kết. |
| `0x405f84` | Stage gửi request `5` tới wrapper. Với `hits = 9`, wrapper chọn nhánh đã phân tích ở phần [Scoring](#scoring). Stage dùng phản hồi cùng game state để khôi phục 50 byte và kiểm tra checksum. |
| `0x40610c` | Sau khi báo `checksum ok`, stage gọi `fwrite` để ghi 50 byte vào `stdout`. Đây là dòng chứa flag. |

Để xem lại kết quả trên Linux AArch64, chạy `./challenge < input.txt`. Dưới đây là phần cuối của lần chơi trên console. Chuỗi 64 ký tự hex nằm cùng dòng với prompt `call>` là output của lượt cuối. Flag nằm ở dòng ngay sau `checksum ok`.

```text
end (l/r)> tile 6/6> call>   d50d413f7eb7070c8da5ff5ea87adc75c04d9b5aa3a67f44db265d6f90a37381
checksum ok
flag{j1t_d3t0ur_m4st3rm1nd_d0m1n0_st4t3_4l1gnm3nt}
```

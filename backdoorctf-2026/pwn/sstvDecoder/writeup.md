# sstvDecoder — BackdoorCTF 2026 (pwn)

> `nc 136.71.32.116 6023`
> **Flag:** `flag{th3y_s41d_n0_l34k_th3y_w3r3_br0k3_4nd_wr0ng_a4l13d}`

Một bài heap pwn glibc 2.39 mà cái hay nằm ở chỗ: **binary thực sự không in ra bất kỳ con trỏ nào**. Mô tả bài còn cố tình trêu: *"No leaks, no handouts, and nothing is for free... Can you make it talk?"*. Lời giải là biến trường `vis` của bộ giải mã SSTV thành một **side-channel oracle** để đọc từng bit của con trỏ.

---

## 1. Tổng quan & attack surface

Binary là một trình "giải mã SSTV Robot36": nhận dữ liệu dạng WAV rồi cố decode thành ảnh.

- **Bảo vệ:** PIE, Full canary, NX, Partial RELRO, glibc 2.39 (Ubuntu 2.39-0ubuntu8.9).
- **Seccomp:** chỉ cho `read/write/open/openat/close/lseek/pread64/mmap/munmap/mprotect/fstat/newfstatat/statx/rt_sigreturn/exit(_group)`; `execve`/`execveat` bị KILL → phải đi hướng **ORW (open-read-write)** để đọc flag.
- **Menu:** `1) upload`, `2) convert/decode`, `3) unload`, `4) quit`. Tối đa 3 slot.

Mỗi lần `upload` cấp một "record" `malloc(0x48)` với layout:

| offset | field |
|--------|-------|
| `0x00` | `name[0x20]` (đọc bằng `scanf("%s")`) |
| `0x20` | `wav_ptr` (con trỏ tới buffer WAV `malloc(size)`) |
| `0x28` | `notes[...]` (đọc bằng `scanf("%s")`) |

## 2. Lỗ hổng: heap overflow qua `scanf("%s")`

Cả `name` (offset 0) và `notes` (offset 0x28) đều đọc bằng `scanf("%s")` **không giới hạn độ dài** → tràn khỏi object `0x48`, đè được **size + con trỏ của chunk kế bên**.

Đặc tính `scanf("%s")` quyết định toàn bộ cách khai thác:
- Chỉ dừng ở whitespace `{09, 0a, 0b, 0c, 0d, 20}`. **`0x00` KHÔNG phải whitespace** → nhúng được NUL giữa token; nhưng luôn có **đúng một NUL** được thêm sau byte cuối.
- `is_safe_filename` dùng `strlen` (dừng ở NUL đầu) + cấm `/`(0x2f), `\`(0x5c), các byte ≤ 0x1f, và chuỗi rỗng/`.`/`..`.
- **Mẹo:** đặt `name = b"A\x00" + <payload tuỳ ý>` → chỉ `"A"` bị kiểm tra, phần sau nhúng tự do (miễn không có whitespace).

> Chính "một NUL bắt buộc ở cuối" này khiến **partial-overwrite giữ nguyên byte cao của con trỏ libc qua `scanf` là bất khả thi** — NUL sẽ đè byte thứ 3, làm địa chỉ văng khỏi libc. Đây là lý do nhiều hướng leak "kinh điển" chết ngay từ đầu.

Buffer WAV thì khác: `read(0, wav, size)` ghi **raw đúng `size` byte**, không NUL, không lọc → đây mới là primitive partial-overwrite NUL-free.

## 3. Vì sao KHÔNG có leak trực tiếp

Đọc hết các hàm cho thấy ba bức tường:

1. **SHA-256 không leak được.** Sau khi upload, chương trình in SHA-256 của buffer. Nhưng vòng `read` lấp **đúng** `size` byte trước khi hash → hash chỉ phủ byte ta ghi, không bao giờ phủ vùng uninitialized/metadata.
2. **Decoder an toàn bộ nhớ.** `parse_wav`, `find_leader`, `read_vis`, `sample_pixel`, `goertzel_mag` đều có guard; ảnh được `calloc` rồi `free` mà **không in ra**; chỉ in "decoded successfully" / "no complete scan lines".
3. **Không có backdoor / format string.** Menu chỉ 1–4. `vis=%d` in ra là số 7-bit do chính audio ta gửi quyết định.

→ Không có con đường nào để chương trình "tự in" một con trỏ. Phải tự tạo kênh leak.

## 4. Ý tưởng cốt lõi: `vis` là một Goertzel side-channel oracle

`decode_robot36` gọi `read_vis(samples, &pos, num_samples, rate)` để đọc **mã VIS 7-bit**. Với mỗi bit:

```
bit_i = ( goertzel_mag(window, N, 1100Hz) > goertzel_mag(window, N, 1300Hz) ) ? 1 : 0
vis  |= bit_i << i
pos  += N
```

trong đó (đã verify bằng gdb, với `rate = 210`):
- `N = int(0.03 * rate) = 6` mẫu / bit.
- Sau khi `find_leader` trả về vị trí leader, `pos` nhảy thêm `2·⌊0.3·rate⌋ + ⌊0.01·rate⌋ + N = 134` mẫu; 7 cửa sổ bit nằm ở mẫu `144, 150, …, 180`.
- `goertzel_mag` dùng detector lệch nửa bin: `theta = 2π·(0.5 + N·f/rate)/N`, `coeff = 2·cos(theta)`, hồi quy `s = x + coeff·s₁ − s₂`, trả `|s₁ − cos(theta)·s₂ , sin(theta)·s₂|`.

**Khai thác:** dùng overflow ở `notes` để **forge size của chunk kế bên**, rồi upload lại sao cho `wav_ptr` của một record đang sống **bị dịch đúng 1 byte**, giữ nguyên các byte cao chưa biết. Khi `convert`, decoder đọc vùng nhớ **chồng lên chính con trỏ heap/libc thật** như là "mẫu âm thanh".

Mỗi mẫu 16-bit trong cửa sổ = 2 byte của con trỏ ta muốn đọc + 2 byte ta tự chọn (qua `notes`). Vì `vis` bit = một **bất đẳng thức Goertzel** trên các mẫu đó, nó trở thành **một bit thông tin về các byte con trỏ chưa biết**. Thay đổi các byte tự chọn làm dịch "ranh giới" bất đẳng thức → **binary-search để khôi phục từng byte con trỏ.**

Vì bất đẳng thức có dạng `vᵀ Q v > 0` với `Q = Mat(1100) − Mat(1300)` (ma trận Goertzel), mỗi query cho một nửa-mặt-phẳng; gom đủ ranh giới rồi giải hệ bậc hai (least-squares) → ra con trỏ. 4 bit nibble thấp (heap căn trang) được brute riêng.

*(Verify oracle: `multibit_probe.py` — `predict == actual` 100% trên mọi lần thử.)*

## 5. Chuỗi khai thác đầy đủ

1. **Leak heap base.** Groom để `wav_ptr` của slot sống chồng lên một con trỏ heap; chạy oracle `recover_heap` → heap base. *(xem `recover_heap` trong `exploit.py`)*
2. **Leak libc base.** Forge một interior chunk lớn, free vào **unsorted bin** → `fd = main_arena+96 = libc+0x204b20`. Dùng lại oracle (`recover_libc`) đọc con trỏ này → libc base. *(2.39 check `bck->fd == victim` không cản vì ta leak chứ không ghi bin.)*
3. **Leak libcrypto base.** Bản ROP đầu fail vì **libcrypto remote KHÔNG nằm ở offset cố định so với libc**. Nên leak `SHA256_Update@GOT` (qua FSOP), tính `crypto = sha_update − 0x33d410`.
4. **Leak stack.** Poison tcache để trỏ một chunk vào `_IO_2_1_stdout_`, dựng **FSOP** (`flags=0xfbad1800`, hạ `_IO_write_base`) → đọc `environ` → ra stack; dò tiếp để tìm **saved return của `do_upload`** trên stack + PIE base.
5. **ROP ORW.** Ghi đè saved return bằng chain `close(3) → open(path) → read → write(1)` dùng gadget từ libc + `pop rdx` từ libcrypto. Thử lần lượt `/flag`, `/flag.txt`, `/home/ctf/flag`, … Seccomp cho phép đúng các syscall này.

FSOP leak primitive (`leakfile` / `do_stdout_leak`): dựng `_IO_FILE` giả với `flags=0xfbad1800`, `_IO_write_base=base`, `_IO_write_ptr=base+len` để `puts`/flush tuôn `len` byte từ địa chỉ tuỳ ý ra socket.

## 6. Hành trình debug remote (phần "đời" nhất)

Local chạy ngon, nhưng remote liên tục **`EOFError` giữa chừng** — service đóng kết nối, không trả byte nào (stderr không nối ra socket nên không thấy abort). Thêm **bộ đếm tiến trình** (stage + query#) để định vị:

| Lần | Hiện tượng | Kết luận |
|-----|-----------|----------|
| v1 | chết ở `recover_heap`, nhưng **luôn ~300.5s** (query #74, #75) | Không phải lỗi layout — là **giới hạn ~5 phút / kết nối** của server |
| v2 | thêm `TCP_NODELAY` + **pipelining** (gửi cả tương tác menu trong 1 write) | qua được `recover_heap`, chết ở `recover_libc` ~300s; query còn ~1.3s |
| v3 | **batch 1 query = 1 write** (`unload+upload+convert`, hàm `S.probe`) → ~1 round-trip thay vì 3 | cả chain ~177s → **ăn flag** |

Bài học kỹ thuật: với oracle cần hàng trăm query qua mạng RTT cao, **số round-trip** mới là trần thực sự, không phải CPU. Gộp I/O (và tắt Nagle) là đòn bẩy lớn nhất. Vòng `retry` + backoff xử lý ASLR xác suất (`poison_name` có thể trúng byte whitespace) và trường hợp remote tạm "No route to host".

## 7. Chạy

```bash
# Local (cần dir /challenge/{challenge,lib} + /challenge/testdata chứa marker; pip install numpy scipy)
python3 -u exploit.py --local

# Remote
TRIES=60 python3 -u exploit.py
```

File:
- `multibit_probe.py` — oracle VIS + harness (`S`, `probe`).
- `unsorted_probe.py` — test forge chunk → unsorted bin.
- `libc_chosen_probe.py` — test oracle libc + dựng payload.
- `exploit.py` — chain đầy đủ (local & remote) + instrumentation + retry.

## 8. Remediation

Gốc rễ là **side channel qua tham số điều khiển bằng dữ liệu**: con trỏ/metadata heap bị tái diễn giải thành "mẫu âm thanh" của người dùng.

- Chặn tràn: `scanf("%31s")` (giới hạn width) cho cả `name` và `notes`, hoặc dùng `fgets` + parse.
- Tách bạch vùng dữ liệu WAV khỏi metadata record; không để `size`/offset chunk do người dùng điều khiển lọt vào đường cấp phát lần sau (chống forge size → overlap).
- Không để nhánh điều khiển (như `vis`) phụ thuộc vào bộ nhớ chưa được khởi tạo / vùng chồng lấn con trỏ.

---

## Flag

`flag{th3y_s41d_n0_l34k_th3y_w3r3_br0k3_4nd_wr0ng_a4l13d}`

![Terminal log — remote flag](./flag.png)

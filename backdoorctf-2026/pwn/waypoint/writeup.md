# Waypoint — Bẻ hướng cache để gọi setcontext

#BackdoorCTF2026 #Pwn #Linux-x86_64 #PIE #Scudo #setcontext

## Challenge

Bài đưa ra một relay console với các lệnh đăng ký contact, audit vùng nhớ, cấp phát storage và wake từ waypoint. Mục tiêu là khai thác service rồi đọc `/app/flag.txt`. File đề là `public.zip`; bên trong gồm:

- `challenge` — ELF Linux x86-64 PIE.
- `run.sh` — chạy binary local.
- `lib/libscudo.so`, `lib/libc.so.6`, `lib/libm.so.6` và `lib/ld-linux-x86-64.so.2` — Scudo và runtime đi kèm.

Service remote: `136.71.32.116:6026`. Trong repo này có `solve.py` và writeup; binary cùng runtime vẫn nằm trong gói đề gốc.

Điểm mấu chốt là `wake` gọi `setcontext` trên context pointer trong BSS. Lời giải leak PIE/libc, điều hướng Scudo secondary cache để `align` chép packet vào workspace, rồi khôi phục thanh ghi để chạy `execve`.

Mình dùng `audit` để đọc lùi từ một contact và tìm các channel có marker đã tạo trước đó. Hai con trỏ nằm ngay trước marker cho biết PIE base và libc base. Sau đó, một lần ghi lệch biên qua `calibrate` thay đổi `CommitBase` và `CommitSize` trong Scudo chunk header. Khi block được thả rồi cấp phát lại qua `align`, packet `ucontext` được chép vào `relay_workspace`; `wake` khôi phục thanh ghi và chuyển tới `execve` với filename `/bin/sh`.

[Challenge](#challenge) · [Quick start](#quick-start) · [ELF analysis](#elf-analysis) · [Heap leak](#heap-leak) · [Scudo cache steering](#scudo-cache-steering) · [setcontext payload](#setcontext-payload) · [Exploit script](#exploit-script) · [Flag](#flag)

## Quick start

Solver hoàn chỉnh nằm trong [solve.py](./solve.py). Script chỉ dùng thư viện chuẩn của Python và kết nối tới dịch vụ mặc định ở `136.71.32.116:6026`.

Chạy các lệnh từ thư mục `public`, nơi chứa `solve.py` và `challenge`.

```bash
python3 solve.py

# Ví dụ khi dịch vụ chạy ở host khác
python3 solve.py ctf.example 6026
```

Để chạy local, trước hết giải nén `public.zip` vào cùng thư mục với `solve.py`. Sau đó mở console bằng:

```bash
./run.sh
```

`solve.py` kết nối tới service qua TCP. Gói đề gốc cung cấp `./run.sh`, binary và runtime để chạy local.

## ELF analysis

`challenge` là ELF Linux x86-64 động, có PIE, Full RELRO, stack canary và NX. Binary chưa bị strip nên các symbol hữu ích vẫn còn tên. Runtime Scudo và libc đi kèm với bản challenge gốc.

| Symbol / hàm | Offset | Vai trò |
|---|---:|---|
| `entry_callback` | `0x28e0` | Con trỏ trong mỗi channel, dùng để leak PIE |
| GOT `write` | — | Con trỏ libc được lưu trong channel |
| `manifest` | `0x8010` | Bảng entry, mỗi entry `0x18` byte |
| `packet` | `0x9810` | Buffer upload dài `0x800` byte |
| `packet_len` | `0xa010` | Độ dài packet |
| `relay_workspace` | `0xb000` | Workspace trong BSS, dài `0x2000` byte |
| `workspace_view()` | `relay_workspace + 0x1000` | Địa chỉ đích mà `align` kiểm tra và `wake` đọc |

Manifest có tối đa 256 entry. Mỗi entry dài `0x18` byte:

| Offset | Field | Kích thước |
|---:|---|---:|
| `+0x00` | Con trỏ object | 8 byte |
| `+0x08` | Kích thước allocation | 8 byte |
| `+0x10` | Cờ active | 4 byte |
| `+0x14` | Loại entry | 4 byte |

Contact có loại 0, reserve có loại 1, channel có loại 2.

Các lệnh liên quan trong console:

| Lệnh | Chức năng |
|---|---|
| `register <size>` | Cấp phát một contact |
| `audit <id> <off> <len>` | Đọc một vùng tương đối với contact |
| `assign <name>` | Cấp phát channel và lưu marker |
| `reserve <size>` | Cấp phát vùng storage lớn |
| `calibrate <id> <off> <len>` | Ghi dữ liệu vào một số field được cho phép |
| `release <id>` | Giải phóng reserve |
| `upload <len>` | Đọc packet vào buffer global |
| `align <size>` | Cấp phát lại và chép packet nếu địa chỉ khớp |
| `wake` | Đọc context pointer trong workspace và gọi `setcontext` |

## Heap leak

`assign` cấp phát channel `0x80` byte và khởi tạo các field trước nhãn:

| Offset trong channel | Nội dung |
|---:|---|
| `+0x28` | Con trỏ channel |
| `+0x30` | `entry_callback`, thuộc PIE |
| `+0x38` | Con trỏ `write` đã resolve trong libc |
| `+0x40` | Marker do ta truyền vào `assign` |

Lệnh `audit` chỉ nhận ID của contact, nhưng offset âm được phép tới `-0x200`. Với `audit <id> -512 512`, `sample_contact` dùng `process_vm_readv` để đọc 512 byte ngay trước buffer contact. Vì contact và channel đều là các allocation nhỏ cùng lớp, một channel có thể xuất hiện trong cửa sổ đọc lùi này.

`sample_span` yêu cầu độ dài không vượt quá trị tuyệt đối của offset âm, nên cửa sổ này kết thúc đúng tại đầu contact. Nó vẫn cho phép đọc dữ liệu của allocation nằm ngay phía trước.

Solver gán các marker có thể nhận diện được, cấp phát contacts theo từng batch, rồi quét kết quả audit. Nếu marker nằm tại offset `m` trong dữ liệu trả về, hai qword ngay trước nó là:

```python
callback = u64(sample, m - 0x10)
write_ptr = u64(sample, m - 0x08)

pie_base = callback - 0x28e0
libc_base = write_ptr - 0x11c7f0
```

`0x28e0` là offset của `entry_callback`. `0x11c7f0` là offset của `write` trong libc đi kèm. Script xác nhận cả hai base căn trang trước khi dùng chúng. Việc tạo marker và contacts theo batch giúp không phụ thuộc vào một bố cục heap duy nhất.

## Scudo cache steering

Sau khi leak, địa chỉ workspace xác định được từ binary:

```text
relay_workspace = PIE_base + 0xb000
workspace      = relay_workspace + 0x1000
               = PIE_base + 0xc000
```

`reserve 0x20000` tạo một allocation lớn do Scudo xử lý bằng secondary allocator. Chunk header của allocation nằm tại `user_ptr - 0x40`. `calibrate` thường chỉ cho phép một số span field cụ thể, nhưng một trường hợp được chấp nhận là offset `-0x30`, length `16`. Span này bắt đầu ở `header + 0x10`, nơi lưu `CommitBase` và `CommitSize` của secondary allocation.

Solver ghi hai qword sau:

```python
fake_commit_base = workspace - 0x1000
fake_commit_size = 0x21000
```

Trình tự lệnh:

```text
reserve 131072
calibrate <reserve_id> -48 16
release <reserve_id>
upload 2048
align 131072
```

`calibrate` nhận đúng 16 byte little-endian của `fake_commit_base` và `fake_commit_size`. Sau `release`, metadata đã sửa đi theo block vào secondary cache. Lần `align 131072` tiếp theo yêu cầu cấp phát `0x20000` byte; vùng giả có base thấp hơn workspace một trang và đủ lớn để cache trả đúng địa chỉ `workspace`.

Hàm xử lý `align` kiểm tra con trỏ trả về có bằng `relay_workspace + 0x1000` hay không. Khi khớp, nó chép packet đã upload vào đó. Đây là bước biến lỗi ghi metadata allocator thành primitive ghi dữ liệu có kiểm soát vào BSS.

## setcontext payload

`wake` gọi `workspace_view()`, đọc qword đầu tiên tại workspace làm context pointer, rồi gọi `setcontext(pointer)`. Packet vì thế bắt đầu bằng con trỏ tới ucontext do mình đặt ngay sau đó:

```text
workspace + 0x000  con trỏ tới ucontext = workspace + 0x010
workspace + 0x010  ucontext và mcontext
workspace + 0x300  chuỗi /bin/sh kết thúc bằng NUL
workspace + 0x320  argv = [workspace + 0x300, NULL]
workspace + 0x500  vùng floating-point state
workspace + 0x7f8  stack pointer
```

Các offset trong mcontext dưới đây tính từ đầu ucontext tại `workspace + 0x10`. Chúng theo layout glibc x86-64 của libc được cung cấp:

| Offset trong ucontext | Thanh ghi / field | Giá trị |
|---:|---|---|
| `+0x68` | `RDI` | Con trỏ tới `/bin/sh` |
| `+0x70` | `RSI` | Con trỏ tới mảng `argv` |
| `+0x88` | `RDX` | `NULL` cho `envp` |
| `+0xa0` | `RSP` | `workspace + 0x7f8` |
| `+0xa8` | `RIP` | `libc_base + 0xeeff0`, offset của `execve` |
| `+0xe0` | `fpregs` | Con trỏ tới `workspace + 0x500` |
| `+0x1c0` | `MXCSR` | `0x1f80` |

`setcontext` khôi phục các thanh ghi và chuyển điều khiển tới `RIP`. Khi đó `execve` nhận `RDI` trỏ tới `/bin/sh`, `RSI=argv` và `RDX=NULL`. Vùng floating-point state cùng MXCSR hợp lệ giúp đường khôi phục context chạy qua các lệnh `fldenv` và `ldmxcsr` của glibc mà không lỗi.

Không cần lệnh `bookmark`: packet tự ghi context pointer và toàn bộ context vào workspace trước khi gọi `wake`.

## Root cause

Chuỗi khai thác kết hợp ba primitive mà console cho phép: `audit` chấp nhận cửa sổ đọc lùi khỏi contact; `calibrate` cho phép ghi đúng 16 byte trước vùng user của một reserve, chạm tới metadata của Scudo; và `align` tin địa chỉ do allocator trả về rồi chép packet vào đó. Cuối cùng, `wake` dùng context pointer trong workspace mà không xác thực nguồn hay nội dung trước khi gọi `setcontext`.

Một phiên bản an toàn cần giới hạn `audit` trong allocation được đăng ký, chỉ cho `calibrate` sửa field thuộc object, và không để dữ liệu do người dùng điều khiển quyết định đích cấp phát hoặc trạng thái mà `setcontext` khôi phục.

## Exploit script

`solve.py` đóng gói toàn bộ chuỗi theo thứ tự:

1. Tạo channel markers rồi đăng ký contacts theo batch.
2. Dùng audit lùi để tìm marker và leak PIE cùng libc.
3. Cấp phát reserve, sửa `CommitBase` / `CommitSize`, rồi giải phóng.
4. Upload packet ucontext và gọi `align` để đặt nó vào workspace.
5. Gọi `wake`, gửi lệnh đọc flag trong shell và in kết quả.

Script đọc prompt màu ANSI đầy đủ, dùng socket TCP trực tiếp và gửi payload nhị phân sau các lệnh `calibrate` / `upload`. Kết nối thành công sẽ in các địa chỉ leak ra stderr, còn flag cùng marker kết thúc được ghi ra stdout.

Một lần chạy thành công:

```text
[+] leak via entry 7, marker offset 0x100: PIE=0x7c7515e2d000, libc=0x7c7515bf8000, workspace=0x7c7515e39000
[+] Scudo secondary cache returned relay_workspace
flag{just_when_i_thought_i_was_out,_they_pull_me_back_in!}
__WAYPOINT_DONE__
```

## Flag

Flag được đọc từ `/app/flag.txt` sau khi `wake` chuyển điều khiển qua `setcontext` tới `execve`:

```text
flag{just_when_i_thought_i_was_out,_they_pull_me_back_in!}
```

# Chronicle — Từ UAF đến SROP

#BackdoorCTF2026 #Pwn #Linux-x86_64 #ELF-PIE #Heap-Reuse #SROP

## Challenge

Bài đưa một console quản lý draft, journal và display. Mục tiêu là khai thác dịch vụ để lấy flag. File đề là `public.zip`; bên trong gồm:

- `challenge` — ELF Linux x86-64, PIE.
- `run.sh` — khởi chạy binary local.
- `lib/libscudo.so`, `lib/libc.so.6`, `lib/libm.so.6` và `lib/ld-linux-x86-64.so.2` — runtime local đi kèm.

Dịch vụ remote chạy tại `136.71.32.116:6025`. Thư mục repo có thêm `solve.py`; binary và runtime vẫn nằm trong gói đề gốc.

Chuỗi khai thác kết hợp ba lỗi: đọc lại draft đã free để leak PIE, tạo journal alias bằng lỗi ghi vượt bảng draft, rồi chuyển callback sang payload SROP để gọi shell.

[Challenge](#challenge) · [Quick start](#quick-start) · [ELF analysis](#elf-analysis) · [UAF leak](#uaf-leak) · [Draft-table overflow](#draft-table-overflow) · [Redirecting apply](#redirecting-apply) · [Callback and SROP](#callback-and-srop) · [Exploit script](#exploit-script) · [Root cause](#root-cause) · [Flag](#flag)

## Quick start

Exploit hoàn chỉnh ở [solve.py](./solve.py). Script dùng pwntools, tự lấy PIE base, tạo journal alias, nạp payload và dò flag trong các đường dẫn phổ biến.

```bash
# Kết nối tới dịch vụ mặc định
python3 solve.py

# Sau khi giải nén public.zip vào cùng thư mục
python3 solve.py --local

# Giữ shell sau khi exploit thành công
python3 solve.py --interactive
python3 solve.py --local --interactive
```

Có thể chỉ định máy chủ và cổng bằng **--host** và **--port**. Chế độ `--local` cần giải nén `public.zip` vào cùng thư mục với `solve.py` để có `run.sh`, binary và runtime.

## ELF analysis

Binary là ELF Linux x86-64 bật Full RELRO, stack canary, NX và PIE. Những lớp bảo vệ này khiến việc đoán địa chỉ gadget hoặc ghi đè return address thông thường không phù hợp. Lời giải thay vào đó dùng callback hợp lệ trong chương trình, pivot stack vào vùng state có thể ghi, rồi khôi phục thanh ghi bằng `rt_sigreturn`.

Các offset dưới đây là offset tương đối với PIE base:

| Symbol | Offset | Vai trò |
|---|---:|---|
| render_entry | 0x1210 | Callback được lưu trong display |
| vector_call | 0x30b0 | pop rax; ret |
| terminal_yield | 0x30c0 | syscall; ret |
| vector_shift | 0x30d0 | mov rsp, rdx; ret |
| draft_count | 0x9008 | Bộ đếm entry đã tạo |
| drafts | 0x9010 | Bảng 128 entry |
| bundle | 0x9c10 | Buffer dài 0x800 byte |
| bundle_len | 0xa410 | Độ dài bundle |
| dossier | 0xa418 | Con trỏ journal hiện tại |
| board_state | 0xb000 | State dùng bởi show, dài 0x1050 byte |

Mỗi entry trong drafts dài 0x18 byte:

```
+0x00  con trỏ buffer       8 byte
+0x08  capacity             8 byte
+0x10  active/state         4 byte
+0x14  kind/type            4 byte
```

Điểm quan trọng là `draft add` có kiểm tra giới hạn 128 entry, còn `journal add` lại ghi vào chính bảng này mà không kiểm tra `draft_count`.

## UAF leak

Lệnh `draft close` giải phóng buffer nhưng chỉ đánh dấu entry inactive; con trỏ buffer cũ vẫn còn. Lệnh read tìm entry bằng find_any, nên nó vẫn chấp nhận entry inactive nếu con trỏ chưa bằng 0. Đây là use-after-free read.

Ta tạo draft 256 byte rồi đóng nó. Sau đó display add xin một vùng 0x100 byte; allocator tái sử dụng chunk vừa được giải phóng. Khi tạo display, chương trình ghi callback `render_entry` ở offset 0x18 của vùng này. Entry draft cũ vẫn trỏ vào chunk đó, nên có thể đọc lại callback:

```
draft add 256
draft close 0
display add
read 0 24 8
```

Lệnh cuối đọc 8 byte tại offset 24. Kết quả là địa chỉ runtime của `render_entry`, từ đó tính được PIE base:

```
leak = PIE_base + 0x1210
PIE_base = leak - 0x1210
```

Leak này vừa cho biết base của ELF để tính gadget, vừa kiểm tra được rằng việc tái sử dụng chunk đã diễn ra như dự kiến.

## Draft-table overflow

Entry draft số 213 nằm ngoài bảng 128 entry, nhưng vẫn có thể được tạo thông qua `journal add`. Ban đầu, sau khi tạo draft ID 0, `draft_count` là 1. Mỗi cặp `journal add` / `journal close` làm bộ đếm tăng thêm một; close không giảm bộ đếm. Sau 212 cặp, lệnh `journal add` kế tiếp nhận ID 213.

Offset entry này:

```
0x9010 + 213 * 0x18 = 0xa408
```

Các field của entry giả đè lên vùng global nằm sau bảng:

| Địa chỉ | Field được ghi | Vùng global bị chồng |
|---:|---|---|
| 0xa408 | drafts[213].buffer | 8 byte cuối của bundle |
| 0xa410 | drafts[213].capacity | bundle_len |
| 0xa418 | drafts[213].active và kind | dossier |

Khi `journal add` cấp phát journal, nó ghi con trỏ buffer vào 0xa408, capacity 0x80 vào 0xa410, rồi cập nhật global `dossier` tại 0xa418. Vì field active và kind cùng phủ lên con trỏ journal, `draft_amend` nhìn thấy entry này như một draft có thể sửa: nửa thấp của con trỏ khác 0 và nửa cao không bằng giá trị đặc biệt 1.

Script gửi 212 cặp lệnh cùng lệnh tạo cuối thành một batch gồm 425 lệnh. Sau đó nó đọc hết 425 prompt trước khi tiếp tục. Cách gửi theo batch tránh mất thời gian chờ từng prompt trên kết nối remote.

## Redirecting apply

Journal lưu các trường điều khiển thao tác apply:

```
journal + 0x10  địa chỉ đích
journal + 0x18  số byte cần đọc
journal + 0x20  capacity tối đa, mặc định 0x800
```

Do ID 213 alias lên journal, lệnh edit có thể sửa địa chỉ đích và độ dài:

```
edit 213 16 8     [8 byte địa chỉ đích]
edit 213 24 8     [8 byte độ dài]
```

Payload đặt ở `board_state` + 0x40; độ dài được đặt là 0x800. Các kiểm tra của `entry_apply` vẫn hợp lệ:

- 0x800 không lớn hơn capacity của journal.
- Đích `board_state` + 0x40 nằm trong state.
- Đích cộng độ dài kết thúc tại `board_state` + 0x840, nhỏ hơn kích thước 0x1050.

Vì vậy apply 2048 sẽ đọc toàn bộ payload vào vùng state mà sau đó show dùng làm callback và stack:

```
apply 2048
```

## Callback and SROP

`display_show` gọi callback theo dạng tương đương:

```
callback = *(uint64_t *)(board_state + 0x40);
arg3     = *(uint64_t *)(board_state + 0x48);
callback(0, 0, arg3);
```

Theo System V AMD64 ABI, đối số thứ ba đi qua RDX. Payload đặt `vector_shift` ở đầu, và đặt `board_state` + 0x50 vào vị trí RDX. Gadget mov rsp, rdx; ret chuyển stack tới phần dữ liệu ta kiểm soát.

| Offset trong payload | Giá trị | Tác dụng |
|---:|---|---|
| 0x00 | PIE + 0x30d0 | Callback vector_shift |
| 0x08 | board_state + 0x50 | Stack mới, truyền qua RDX |
| 0x10 | PIE + 0x30b0 | Gadget pop rax; ret |
| 0x18 | 15 | Số syscall rt_sigreturn |
| 0x20 | PIE + 0x30c0 | Gadget syscall; ret |
| 0x28 | SigreturnFrame | Trạng thái thanh ghi được khôi phục |
| 0x700 | /bin/sh và byte NUL | Chuỗi truyền cho execve |

Luồng thực thi:

1. show gọi callback với RDX = `board_state` + 0x50.
2. `vector_shift` pivot RSP tới vùng payload. Lệnh ret tiếp theo lấy `vector_call`.
3. `vector_call` nạp RAX = 15, rồi chuyển tới gadget syscall.
4. `rt_sigreturn` đọc frame ngay sau gadget và khôi phục các thanh ghi.
5. Frame đặt RAX = 59, RDI trỏ tới chuỗi /bin/sh, RSI = 0, RDX = 0, và RIP trỏ tới `terminal_yield`.
6. Syscall tiếp theo thực hiện `execve`("/bin/sh", NULL, NULL).

Stack pivot và sigreturn frame đều nằm trong `board_state`. Không cần ghi đè return address của hàm đang chạy. NX không chặn chuỗi này vì payload chỉ điều khiển các gadget sẵn có, không thực thi shellcode trên heap.

## Exploit script

solve.py kết hợp các bước trên thành một exploit:

1. Tạo UAF leak để tính PIE base.
2. Tạo journal ID 213 qua 212 cặp add/close và một lần add cuối.
3. Sửa destination cùng length của journal thông qua entry alias.
4. Gửi payload SROP bằng apply.
5. Gọi show để lấy shell, rồi dò các đường dẫn flag thường gặp.

Script hỗ trợ kết nối remote mặc định tới 136.71.32.116:6025, hoặc chạy local bằng ./run.sh. Khi muốn kiểm tra shell trực tiếp, dùng --interactive.

## Root cause

Chuỗi khai thác dựa trên hai lỗi chính: `draft close` giữ lại con trỏ đã free trong khi read cho phép truy cập entry inactive; và `journal add` không kiểm tra giới hạn của bảng drafts. Lỗi thứ hai cho phép entry 213 ghi đè các global kế bên, tạo alias để sửa journal.

Ngoài ra, `journal add` cấp phát 0x80 byte nhưng gọi memset dài 0x88 byte, ghi tràn thêm 8 byte. Lỗi heap overflow này không cần thiết cho exploit chính.

Để xử lý các lỗi cốt lõi, mọi lệnh tạo entry cần kiểm tra giới hạn trước khi ghi vào bảng; khi giải phóng buffer cần xóa con trỏ; và lệnh đọc/sửa cần yêu cầu entry active cùng kiểm tra bounds nhất quán.

## Flag
<img width="785" height="211" alt="image" src="https://github.com/user-attachments/assets/b4d8c794-090a-484f-a366-7104737f6af6" />

Sau khi show chuyển sang shell, script dò các vị trí flag thường gặp và in kết quả. Lần khai thác remote đã nhận được:

```
flag{you_think_im_crazy_the_way_ive_been_cooking_this}
```

# Secure File Vault - Mã nguồn Đề 2

Ứng dụng lab cho môn **Thực hành bảo mật hệ thống thông tin nâng cao**. Phạm vi bàn giao là mã nguồn theo bốn câu của đề: Flask/Cipher Lab, desktop PyQt5, lưu trữ và chia sẻ tệp mã hóa, giấu tin và giám sát. Không bao gồm báo cáo PDF hay slide.

Tệp được mã hóa ở desktop trước khi tải lên. Máy chủ chỉ nhận bản mã, metadata đã mã hóa, chữ ký và khóa tệp đã bọc. Mật khẩu tài khoản dùng cho đăng nhập; mật khẩu tệp khóa dùng để mở khóa riêng tại client. Đây là hai mật khẩu độc lập.

## 1. Cài đặt và chạy

Đã kiểm thử với Python **3.13.14** trên Linux. Khuyến nghị Python 3.13, môi trường ảo riêng và mạng loopback hoặc mạng máy ảo của nhóm. Các lệnh dưới đây chạy **trong thư mục Final**.

```bash
cd Final
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python manage.py init
python manage.py create-admin admin
python manage.py serve
```

`create-admin` hỏi mật khẩu tương tác, không có tài khoản hoặc mật khẩu mặc định. Máy chủ khởi động tại:

| Cổng mặc định | Dịch vụ | Vai trò |
| --- | --- | --- |
| 8443/TCP | Flask qua HTTPS | Đăng nhập, REST API, quản trị, Cipher Lab |
| 9444/TCP | Socket, DH được xác thực và AES-GCM | Truyền bản mã theo chunk, tối đa 32 kết nối đồng thời |
| 8080/TCP | HTTP thử nghiệm, chỉ mở khi chạy riêng với `--lab-http --https-port 8080` | Đối chiếu gói tin trong lab |

Mặc định chỉ bind `127.0.0.1`. Khởi chạy desktop trong terminal khác:

```bash
source .venv/bin/activate
python -m ui.desktop
```

1. Tab **Quản lý khóa**: chọn ECC P-256 hoặc RSA 3072, sinh và lưu `.vaultkey` bằng mật khẩu ít nhất 10 ký tự. Hoặc nhập đúng tệp khóa đã có.
2. Tab **Kết nối và tài khoản**: đăng ký người dùng mới hoặc đăng nhập tài khoản admin đã tạo. Lần đầu đăng nhập sẽ công bố **khóa công khai** của bundle đang mở. Khóa riêng không được gửi lên server.
3. Tab **Kho tệp**: tải lên, làm mới danh sách, chọn hàng và tải về. Mặc định truyền qua socket; có thể chọn REST để thử API HTTPS.
4. Khi chia sẻ cho `bob`, bob cần đăng nhập và công bố khóa trước. So sánh fingerprint của bob qua kênh tin cậy, nhập `bob` vào ô người nhận rồi bấm **Tin khóa**, sau đó **Chia sẻ**. Bob cũng cần tin khóa của chủ tệp trước khi tải xuống.
5. **Thu hồi quyền** chặn các yêu cầu tải chunk về sau. Nó không xóa được bản sao hoặc khóa mà bob đã lưu trước đó.

Giao diện web: `https://localhost:8443/`, Cipher Lab: `https://localhost:8443/cipher-lab`. Quản trị viên xem CPU/RAM/kết nối và nhật ký; người dùng thường chỉ xem các tệp mình được cấp quyền. Trình duyệt cần tin cậy chứng chỉ lab sau khi đối chiếu fingerprint; desktop/CLI luôn xác minh chứng chỉ.

### Chạy trên máy ảo

Sinh chứng chỉ ngay từ đầu với đúng IP/DNS trong SAN:

```bash
python manage.py --data data-vm init --hosts localhost,127.0.0.1,192.168.56.10
python manage.py --data data-vm create-admin admin
python manage.py --data data-vm serve --bind 192.168.56.10
```

Sao chép **chỉ** `cert.pem` và `server-info.json` sang máy client qua kênh tin cậy. Không sao chép `tls-key.pem`, `channel-key.pem`, `cookie-secret` hoặc cơ sở dữ liệu. Sau đó chạy:

```bash
python -m ui.desktop --url https://192.168.56.10:8443 --ca cert.pem --server-info server-info.json
```

`server-info.json` chứa fingerprint khóa ký handshake socket. Cần xác minh file này bên ngoài kết nối đang thiết lập; không tự lấy fingerprint từ một máy chủ chưa được tin cậy. Nếu thay cổng khi `serve`, máy chủ cập nhật thông tin cổng trong file này; sao chép lại bản đã cập nhật. Để đổi SAN của chứng chỉ đã sinh, hãy dùng một thư mục dữ liệu mới và phân phối lại chứng chỉ/fingerprint một cách có kiểm soát.

### Qt Designer

`ui/main.ui` là layout XML chỉnh sửa được bằng **Qt Designer**. Desktop nạp trực tiếp bằng `PyQt5.uic.loadUi`; không cần sinh file Python mỗi lần sửa layout. Nếu máy có Qt Designer:

```bash
designer ui/main.ui
```

## 2. Cấu trúc và đối chiếu yêu cầu

```text
Final/
  manage.py                # init, create-admin, serve, audit-check
  crypto/
    classical.py           # ABC + 5 mã cổ điển, tần suất, vét cạn Caesar
    rsa.py                 # Miller-Rabin, RSA, OAEP, PSS tự cài đặt
    dh.py                  # DH tự cài đặt, nhóm ffdhe3072
    keys.py                # RSA/ECC bundle, Scrypt, bọc khóa, fingerprint
    vault.py               # AES-GCM theo chunk, SHA-256, chữ ký, metadata
    stego.py               # LSB RGB trong PNG, CRC, kiểm tra dung lượng
  web/
    models.py              # SQLite users/tokens/files/grants/audit
    services.py            # Nghiệp vụ, quota, quyền, khóa tài khoản
    app.py                 # Flask routes, CSRF, cookie, REST API
    templates/ static/     # Web quản trị và Cipher Lab, biểu đồ SVG offline
  network/
    identity.py            # Chứng chỉ tự ký và danh tính máy chủ
    protocol.py            # Frame, DH, ký transcript, HKDF, AEAD kênh
    server.py              # Threading socket server
    client.py              # API client và mã hóa/giải mã tại máy người dùng
  ui/
    main.ui desktop.py     # Qt Designer và PyQt5, tác vụ nền QThread
  monitor/agent.py          # psutil + Telegram có rate limit
  lab/                     # Port Scanner, Scapy, thử sai mật khẩu, so sánh policy
  tools/                   # CLI và benchmark RSA/ECC
  docs/                    # Ba sơ đồ trình tự Mermaid
  tests/                   # Unit, HTTP/TLS/socket, phân quyền, UI
  evidence/                # Số liệu benchmark, so sánh lockout, kết quả pytest
  requirements.txt
```

| Yêu cầu | Nơi triển khai / cách chạy |
| --- | --- |
| Câu 1: Flask OOP, route/service/model | `web/app.py`, `VaultService`, `Store`; đăng ký, đăng nhập, phiên, API chunk |
| Câu 1: 5 mã cổ điển dùng lớp cha chung | `ClassicalCipher`, Caesar, Vigenere, RailFence, Playfair, Transposition |
| Câu 1: tần suất, biểu đồ, bẻ Caesar | `/cipher-lab`, SVG A-Z và toàn bộ 26 khóa |
| Câu 1: kiểm thử, dependencies, README | `tests/`, `requirements.txt`, tài liệu này |
| Câu 2: tự cài RSA/Miller-Rabin | `crypto/rsa.py`; không gọi thư viện RSA để sinh/mã hóa/giải mã/ký/xác minh |
| Câu 2: ECC ECDSA/ECDH | `KeyBundle` dùng cryptography; tách riêng khóa ECDSA và ECDH |
| Câu 2: desktop QtDesigner, import/export, ký/xác minh | Hai tab đầu desktop; `.vaultkey` luôn được bảo vệ bằng mật khẩu |
| Câu 2: mã hóa lai | AES-256-GCM; wrap RSA-OAEP hoặc ECDH/HKDF/AES-GCM |
| Câu 2: bảng số liệu thực tế RSA/ECC | `tools/benchmark.py`, `evidence/benchmark.json` và `.csv` |
| Câu 3: socket và >=3 client | `VaultSocketServer`, kiểm thử với barrier giữ 3 phiên xác thực đồng thời |
| Câu 3: DH tự cài, nonce mỗi chunk | `crypto/dh.py`, `network/protocol.py`, `crypto/vault.py` |
| Câu 3: SHA-256, chữ ký, cảnh báo sửa tệp | Manifest ký; metadata mã hóa chứa SHA-256 bản rõ; download kiểm tra trước khi xuất bản |
| Câu 3: chia sẻ/thu hồi, server không thấy khóa rõ | `make_grant`, `VaultClient.share/revoke`, kiểm tra ACL ở từng chunk |
| Câu 3: ba sơ đồ trình tự | [Tải lên](docs/upload.mmd), [tải về](docs/download.mmd), [chia sẻ](docs/share.mmd) |
| Câu 4: Base64 và LSB | Base64 trong JSON/metadata mã hóa, token Base64url; tab giấu tin và CLI |
| Câu 4: SSL/TLS tự ký | `manage.py init`, HTTPS mặc định, SAN và xác minh CA ở client |
| Câu 4: psutil, audit, Telegram | `monitor/agent.py`, dashboard admin; cảnh báo khóa tài khoản / tài nguyên |
| Câu 4: Port Scanner, Scapy, dò mật khẩu thấp | `lab/port_scanner.py`, `scapy_lab.py`, `password_probe.py` |
| Câu 4: khóa tạm thời và đo lại | `lockout_comparison.py`, `evidence/lockout-comparison.json` |
| Câu 4: cổng, dịch vụ và mối đe dọa | Các bảng trong README này |

## 3. Quy ước mật mã và lưu trữ

- **Mã cổ điển**: Caesar/Vigenère chỉ biến đổi chữ ASCII, giữ dấu cách/ký tự ngoài ASCII. Rail Fence và Transposition giữ nguyên chuỗi Unicode. Playfair chuẩn hóa A-Z, gộp J thành I, chèn X (Q khi ký tự đang xét là X). Giải mã Playfair giữ ký tự đệm vì không thể biết chắc X/Q nào là dữ liệu thật. Khóa Transposition có ký tự trùng được sắp ổn định theo vị trí ban đầu. Các mã này chỉ phục vụ học tập.
- **RSA**: mặc định 3072 bit, `e=65537`; p/q sinh bằng `secrets`, Miller-Rabin 64 vòng. Tự viết MGF1, OAEP-SHA256, PSS-SHA256 với salt 32 byte và phép toán RSA. Phép toán riêng có blinding. Không dùng textbook RSA để bọc khóa hoặc ký. Bundle RSA dùng hai cặp khóa riêng cho mã hóa và chữ ký.
- **ECC**: P-256, ECDSA/SHA-256 cho chữ ký; cặp khóa ECDH riêng cho bọc khóa. Mỗi lần wrap sinh khóa ECDH tạm, HKDF-SHA256 sinh KEK rồi AES-GCM bọc khóa tệp. Không gọi ECDSA là thuật toán mã hóa.
- **Tệp**: khóa AES 32 byte ngẫu nhiên **mới cho từng upload**, chunk bản rõ 256 KiB. Nonce chunk = prefix ngẫu nhiên 8 byte + chỉ số 4 byte big-endian. Chỉ số `0xFFFFFFFF` dành riêng cho metadata; tối đa 512 chunk nên không trùng nonce. Retry gửi lại **bản mã đã có**, không mã hóa lại dữ liệu thay đổi dưới cùng nonce/key.
- **AAD**: phiên bản, file UUID, chủ tệp, index và tổng số chunk. GCM tag 16 byte/chunk. Mỗi chunk có SHA-256 của bản mã trong manifest ký; metadata mã hóa chứa tên tệp, kích thước và SHA-256 toàn bộ bản rõ. Chữ ký manifest cũng ràng buộc metadata mã hóa.
- **Grant**: chủ tệp ký payload gồm UUID, hash manifest, người nhận, fingerprint bundle nhận, khóa đã bọc và phiên bản ACL. RSA label hoặc AAD/KDF context ràng buộc khóa bọc với UUID/người nhận/fingerprint. Server kiểm tra chữ ký chủ tệp, khóa người nhận và phiên bản ACL; replay grant cũ sau thu hồi bị từ chối.
- **Kênh socket**: DH tự cài trên ffdhe3072 của RFC 7919, số mũ bí mật 384 bit; kiểm tra biên và nhóm con của public key. Máy chủ ký transcript gồm hai public key, hai nonce và nhóm. Client đối chiếu fingerprint đã ghim, xác minh chữ ký rồi HKDF sinh **hai khóa khác nhau cho hai chiều**. Nonce kênh = 4 byte 0 + sequence 8 byte; mỗi chiều có bộ đếm riêng, nằm trong AAD. Replay/sửa/đảo khung làm GCM thất bại. Token chỉ gửi sau xác thực handshake.
- **Khóa riêng trên đĩa**: Scrypt N=32768, r=8, p=1; salt 16 byte và AES-GCM với nonce 12 byte. Header KDF được xác thực làm AAD; tham số KDF không tùy ý nhận từ file. Ghi khóa và tệp giải mã qua file tạm rồi đổi tên; lỗi toàn vẹn không ghi đè bản tải xuống trước đó.
- **Base64**: biểu diễn binary trong JSON; token ngẫu nhiên 32 byte được biểu diễn Base64url. Base64 là **mã hóa biểu diễn**, không bảo mật và không thay thế AES/TLS.
- **Mật khẩu/phiên**: Scrypt với salt riêng từng tài khoản; server lưu hash token, token hết hạn sau 1 giờ. Cookie trình duyệt HttpOnly, Secure với HTTPS, SameSite=Strict; form có CSRF. API dùng Bearer header, không nhận cookie để thay thế xác thực API.

Giới hạn mặc định: 128 MiB/tệp, 512 MiB dữ liệu sở hữu/tài khoản, tối đa 1.000 tệp và 5 upload dở, frame tối đa 2 MiB. Tệp hoàn tất bất biến; tải phiên bản mới tạo UUID mới. Client dọn upload khi gặp lỗi; nếu tiến trình bị tắt đột ngột, dùng CLI `pending`/`cancel` để dọn phần dở. Server chỉ công bố tệp sau khi kiểm tra đủ hash/kích thước các chunk.

## 4. CLI không cần desktop

```bash
python -m tools.cli keygen --algorithm ECC --output alice.vaultkey
python -m tools.cli public --key alice.vaultkey --output alice.public.json
python -m tools.cli sign hello.txt --key alice.vaultkey --output hello.sig.json
python -m tools.cli verify hello.txt --signature hello.sig.json --public alice.public.json
python -m tools.cli remote --key alice.vaultkey --username alice register
python -m tools.cli remote --key alice.vaultkey --username alice upload hello.txt
python -m tools.cli remote --key alice.vaultkey --username alice list
```

Các lệnh `remote` hỏi mật khẩu mở file khóa và mật khẩu tài khoản, tự đăng xuất khi xong. Đặt `--url`, `--ca`, `--server-info`, `--trust-store` trước tên thao tác nếu dùng máy khác. Các thao tác bổ sung (thay `FILE_UUID`, `BOB_FINGERPRINT` bằng giá trị thật):

```bash
python -m tools.cli remote --key alice.vaultkey --username alice fingerprint bob
python -m tools.cli remote --key alice.vaultkey --username alice trust bob BOB_FINGERPRINT
python -m tools.cli remote --key alice.vaultkey --username alice share FILE_UUID bob
python -m tools.cli remote --key alice.vaultkey --username alice revoke FILE_UUID bob
python -m tools.cli remote --key alice.vaultkey --username alice download FILE_UUID --output recovered.txt
python -m tools.cli remote --key alice.vaultkey --username alice pending
python -m tools.cli remote --key alice.vaultkey --username alice cancel FILE_UUID
```

`fingerprint bob` chỉ tra cứu, **không tự xác thực danh tính**. Phải đối chiếu giá trị do bob cung cấp qua kênh độc lập trước `trust`. Trust store từ chối ghi đè một fingerprint đã ghim bằng giá trị khác. Tài khoản hiện tại cũng không cho đổi bundle công khai tại chỗ: dùng đúng file khóa đã công bố hoặc tài khoản mới cho bộ khóa mới.

## 5. LSB PNG và khóa dự phòng

```bash
python -m tools.cli hide carrier.png alice.vaultkey --output backup.png
python -m tools.cli extract backup.png --output restored.vaultkey
```

Chỉ giấu **tệp khóa đã được mã hóa bằng mật khẩu**. Watermark văn bản có thể giấu/trích xuất ngay trên desktop. Dung lượng tối đa `floor(width * height * 3 / 8) - 14` byte (header magic 6 byte, length 4 byte, CRC32 4 byte). Ảnh 1024×1024 chứa tối đa 393.202 byte. Giữ nguyên alpha, từ chối payload quá dung lượng và kiểm tra CRC khi trích xuất.

LSB không cung cấp bí mật hoặc chữ ký; CRC chỉ phát hiện hỏng ngẫu nhiên. Thống kê bit thấp có thể phát hiện giấu tin; resize, nén mất dữ liệu, đổi JPEG hoặc chỉnh màu có thể phá payload. Không dùng watermark LSB làm bằng chứng bản quyền duy nhất.

## 6. Giám sát và Telegram

`psutil` lấy mẫu mỗi 5 giây: CPU hệ thống, RAM hệ thống, RSS tiến trình và kết nối INET của tiến trình server. Dashboard quản trị hiện mẫu mới khi tải lại trang. Nếu OS không cho đọc kết nối, giao diện ghi rõ lỗi quyền thay vì báo số 0 là kết quả đo.

- 5 lần sai liên tiếp: khóa tài khoản 300 giây; đăng nhập đúng sau hết hạn mở lại. Có thêm giới hạn 10 yêu cầu đăng ký/đăng nhập/phút/IP.
- CPU hoặc RAM >=85% trong 3 mẫu liên tiếp: tạo cảnh báo tài nguyên. Có thể đổi ngưỡng bằng `serve --cpu-threshold`/`--ram-threshold`.
- Telegram mặc định tắt. Chỉ bật khi tự cấu hình bot/chat của nhóm trước khi chạy máy chủ:

```bash
export TELEGRAM_BOT_TOKEN='YOUR_LAB_BOT_TOKEN'
export TELEGRAM_CHAT_ID='YOUR_LAB_CHAT_ID'
python manage.py serve
```

Rate limit: mỗi loại cảnh báo/tài khoản tối đa một lần/300 giây, toàn cục tối đa một lần/30 giây. Gửi nền, timeout 5 giây, không log URL chứa bot token. Kiểm thử dùng hàm nhận giả trong bộ nhớ, **không gửi Telegram thật**.

Audit ghi đăng ký, đăng nhập sai/khóa/đúng, công bố khóa, bắt đầu/hoàn tất/hủy upload, bắt đầu download, chia sẻ, thu hồi. Không ghi mật khẩu, token thô, khóa hay nội dung tệp. Các bản ghi nối SHA-256 để phát hiện thay đổi đơn giản:

```bash
python manage.py audit-check
```

Chuỗi băm không chống được người có toàn quyền sửa DB rồi tính lại toàn chuỗi hoặc xóa đuôi log. Triển khai thật cần checkpoint/nhật ký ký gửi sang nơi độc lập.

## 7. Kiểm thử và số liệu đo

Lần xác nhận đi kèm: **34/34 kiểm thử đạt**, không lỗi/không bỏ qua; biên bản máy đọc được ở `evidence/tests.xml`.

```bash
python -m pytest -q --junitxml=lab-output/tests.xml
python -m tools.benchmark --output lab-output/benchmark.json
python -m lab.lockout_comparison --output lab-output/lockout-comparison.json
```

Kiểm thử tự dựng dịch vụ trên **127.0.0.1 với cổng tạm**, dùng TLS thật và socket thật. Qt chạy offscreen trong fixture. Có vector mã cổ điển, RSA tự viết đối chiếu hai chiều với cryptography (chỉ trong test), DH/khóa ngoài nhóm, wrap sai context, mật khẩu file khóa sai, file rỗng/nhiều chunk, sửa bản mã/chữ ký, bảo toàn file đích khi lỗi, LSB quá dung lượng, ACL/replay/thu hồi, CSRF, quyền admin, rate limit, ba phiên đồng thời và thao tác GUI.

Số đo đi kèm là từ lần chạy thật tại môi trường kiểm thử, 3 lần sinh khóa và 20 lần ký/xác minh; dùng median. Dữ liệu thô, phiên bản và bối cảnh đo nằm trong `evidence/benchmark.json`.

| Chỉ số | RSA 3072 tự cài | ECDSA P-256 thư viện |
| --- | ---: | ---: |
| Số bit khóa tham số chính | 3072 | 256 |
| Mức an toàn cổ điển xấp xỉ | 128 bit | 128 bit |
| Public key SPKI DER | 422 byte | 91 byte |
| Chữ ký ở mẫu đo | 384 byte | 72 byte (DER thay đổi độ dài) |
| Sinh một cặp khóa, median | 6343,894314 ms | 0,037634 ms |
| Ký, median | 83,591640 ms | 0,030764 ms |
| Xác minh, median | 0,417017 ms | 0,084656 ms |

Đây là so sánh **hai cách cài đặt**: RSA chạy phép toán Python, ECC dùng native backend của thư viện. Không suy ra mọi triển khai RSA chậm hơn ECC đúng tỷ lệ này. Bundle dùng hai cặp khóa nên thời gian sinh bundle không bằng một dòng sinh một cặp trong bảng. Nhóm DH ffdhe3072 có ước lượng riêng khoảng 125 bit trong RFC 7919; không suy từ AES-256 rằng cả hệ thống đạt 256 bit.

`lockout_comparison` dùng Flask test client độc lập và đồng hồ giả để kiểm tra hết hạn, không gửi gói tin dò mật khẩu ra mạng. Kết quả lưu kèm: trước policy, sau 6 lần sai mật khẩu đúng vẫn trả 200; sau policy, lần sai thứ 6 và lần đúng ngay sau đó trả 429; sau 301 giây mô phỏng, mật khẩu đúng trả 200.

## 8. Thực nghiệm mạng trong lab của nhóm

Các công cụ chỉ nhận IPv4 số thuộc loopback hoặc RFC1918, giới hạn cổng/tốc độ. Chỉ đưa địa chỉ máy do nhóm sở hữu vào lệnh. Không chạy trên hệ thống người khác.

### Port Scanner và Scapy

```bash
python -m lab.port_scanner --target 127.0.0.1 --ports 8080,8443,9444
sudo .venv/bin/python -m lab.scapy_lab scan --target 127.0.0.1 --ports 8443,9444 --output lab-output/scapy-scan.json
sudo .venv/bin/python -m lab.scapy_lab capture --target 127.0.0.1 --ports 8443 --iface lo --seconds 20 --output lab-output/tls.pcap
```

Port Scanner dùng TCP connect, tối đa 32 cổng, cách 0,2 giây. Scapy SYN scan tối đa 16 cổng, nghỉ 1 giây, đóng kết nối SYN-ACK bằng RST. Capture tối đa 60 giây/5.000 gói phù hợp, giữ pcap tại máy lab. Raw socket/capture cần quyền hệ điều hành; không yêu cầu quyền root cho web/desktop thông thường. Đổi `lo` sang interface của máy ảo khi cần.

### So sánh HTTP và HTTPS

Máy chủ bình thường vẫn dùng HTTPS. Để đo HTTP, dùng **thư mục dữ liệu riêng** với tài khoản và mật khẩu chỉ dành cho lab:

```bash
python manage.py --data lab-http-data init
python manage.py --data lab-http-data create-admin labuser
python manage.py --data lab-http-data serve --lab-http --https-port 8080 --socket-port 9445
```

Trong các terminal khác, bắt lưu lượng rồi chạy thử sai cường độ thấp:

```bash
sudo .venv/bin/python -m lab.scapy_lab capture --target 127.0.0.1 --ports 8080 --iface lo --seconds 20 --output lab-output/http.pcap
python -m lab.password_probe --url http://127.0.0.1:8080 --username labuser --lab-http --output lab-output/http-probe.json
```

Tạo tài khoản lab tương tự trên máy chủ HTTPS, sau đó đo với chứng chỉ tin cậy:

```bash
python -m lab.password_probe --url https://127.0.0.1:8443 --ca data/cert.pem --username labuser --output lab-output/https-probe.json
```

Probe chỉ thử một mật khẩu sai cố định, mặc định 6 lần, tối đa 8 lần, 1 lần/giây, không có danh sách mật khẩu. Đối chiếu HTTP status và thời gian trong JSON, kiểm tra `login_failed`/`login_locked` trong audit, rồi xác nhận mật khẩu đúng dùng được sau thời gian khóa. Khi so sánh pcap: HTTP để lộ header/body đăng nhập và bearer token; TLS che nội dung ứng dụng trên đường truyền. Nội dung tệp vẫn được AES-GCM tại client ngay cả khi dùng REST trong lab HTTP.

TCP connect scanner và các luồng TLS/socket đã được kiểm tra tự động. Công cụ Scapy/capture và Telegram được cung cấp để nhóm chạy với interface/quyền/bot thực tế; không có pcap hay tin nhắn Telegram giả được gắn nhãn là kết quả thực nghiệm.

## 9. Mối đe dọa còn lại

| Mối đe dọa / giới hạn | Cơ chế hiện có | Giới hạn và hướng khắc phục |
| --- | --- | --- |
| MITM khi chưa xác thực khóa | TLS xác minh chứng chỉ; socket ký transcript và ghim fingerprint; ghim bundle người dùng | Phải trao fingerprint/chứng chỉ qua kênh độc lập. Máy người dùng hoặc trust store bị chiếm thì cần khôi phục danh tính tin cậy |
| Replay hoặc sửa chunk | AEAD kênh có sequence, GCM tệp gắn index/count, manifest ký, ACL version tăng | Máy chủ độc hại có thể che giấu sự kiện/hiển thị trạng thái quyền cũ; cần chứng thực trạng thái phía client nếu mở rộng mô hình |
| Rò rỉ metadata | Tên/hash bản rõ nằm trong metadata mã hóa | Server vẫn thấy tài khoản, quan hệ chia sẻ, kích thước bản mã, số chunk, thời điểm; có thể thêm padding và giảm log |
| Dò mật khẩu / làm cạn tài nguyên | Scrypt, khóa tạm, rate limit IP cho auth, quota, giới hạn frame/32 socket | Khóa theo tài khoản có thể bị lợi dụng để gây từ chối dịch vụ; triển khai thật cần reverse proxy, rate limit mạng và giám sát |
| Người nhận giữ khóa sau thu hồi | Kiểm tra ACL từng chunk, xóa grant phía server, từ chối replay grant cũ | Không thu lại được dữ liệu đã biết. Muốn bảo vệ phiên bản mới phải sinh khóa mới, mã hóa lại và cấp envelope mới cho người còn quyền |
| Mất/lộ khóa riêng | File khóa có mật khẩu; LSB chỉ chứa bản sao đã mã hóa | Không có khôi phục qua server. Mất khóa và backup thì mất khả năng giải mã; lộ khóa cần quy trình xoay khóa và mã hóa lại |
| Audit bị sửa bởi quản trị hệ điều hành | Hash chain phát hiện chỉnh sửa đơn giản | Chưa có neo tin cậy ngoài máy chủ; cần log từ xa/ký checkpoint |
| Kênh phụ RSA tự viết | OAEP/PSS, nguồn ngẫu nhiên an toàn và blinding | Số nguyên Python và xử lý lỗi không được chứng minh constant-time; dùng provider đã kiểm định trong sản phẩm thật |
| Client bị xâm nhập | Không gửi khóa riêng lên server | Keylogger, malware và swap có thể đọc bản rõ/khóa trong RAM; cần OS/key store và quản lý endpoint |
| Ứng dụng lab | Tách module, xác thực, TLS, kiểm thử hồi quy | Flask development server phù hợp demo; triển khai thật cần WSGI/reverse proxy, backup/khôi phục, quản lý chứng chỉ và đánh giá độc lập |

Không lưu key/data/password/token/capture thực tế vào kho mã nguồn. `.gitignore` loại các thư mục trạng thái mặc định và file khóa. Không chạy cùng một thư mục dữ liệu bằng hai tiến trình `serve`; dùng thư mục riêng cho từng máy chủ thí nghiệm.

## 10. Tài liệu tham chiếu

- [RFC 8017 - PKCS #1 RSA OAEP/PSS](https://www.rfc-editor.org/rfc/rfc8017)
- [RFC 7919 - ffdhe3072 và kiểm tra public key](https://www.rfc-editor.org/rfc/rfc7919)
- [RFC 5869 - HKDF](https://www.rfc-editor.org/rfc/rfc5869)
- [NIST SP 800-57 Part 1 Rev.5, Table 2 - mức an toàn tương đương](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-57pt1r5.pdf)
- [cryptography - AEAD và yêu cầu không tái sử dụng nonce](https://cryptography.io/en/latest/hazmat/primitives/aead/)
- [cryptography - ECC, ECDSA và ECDH](https://cryptography.io/en/latest/hazmat/primitives/asymmetric/ec/)
- [Flask - Security Considerations](https://flask.palletsprojects.com/en/stable/web-security/)
- [OWASP - Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)
- [PyQt5 - Using Qt Designer](https://www.riverbankcomputing.com/static/Docs/PyQt5/designer.html)
- [RFC 4648 - Base64](https://www.rfc-editor.org/rfc/rfc4648)

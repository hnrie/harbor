# Urban VPN → proxy (API only)

Biến Urban VPN thành HTTP proxy chỉ bằng API — **không cần extension, không cần app, không cần browser**.
Dịch ngược từ extension Chrome `Urban VPN Proxy` v5.14.4; đã kiểm chứng chạy thật.

## Yêu cầu

Python 3.8+ và **chỉ thư viện chuẩn** (không cần `pip install` gì).

## Chạy

```bash
python urban_proxy.py --country AU         # mặc định bind 127.0.0.1:8899
curl -x http://127.0.0.1:8899 https://api.ipify.org
```

Tuỳ chọn:

```
--country CC       ISO2, ISO3, tên nước, hoặc "auto" = gần nhất  (mặc định: auto)
--host ADDR        địa chỉ listen (IPv4 hoặc IPv6)               (mặc định: 127.0.0.1)
--port N           cổng listen                                   (mặc định: 8899)
--rotate SECONDS   đổi server mỗi N giây                         (mặc định: 0 = giữ nguyên server)
```

Xem thông tin trước khi chạy:

```bash
python urban_client.py --list-countries            # danh sách nước free + số server
python urban_client.py --country DE --proxy-token  # xem token proxy thật
python urban_client.py --autoserver --proxy-token  # server auto hiện tại + token
python urban_client.py --reauth                    # ép đăng ký user ẩn danh mới khi cần
python -m unittest -v test_urban.py                # chạy bộ test offline
```

Đã kiểm chứng (IP trực tiếp của máy là `171.243.62.249` / VN):

| Chọn | IP ra | Nơi | ASN |
|---|---|---|---|
| AU | 182.54.232.23 | Sydney | AS45887 GPLHost |
| US | 162.249.172.18 | New York | — |
| DE | 193.108.116.245 | — | — |
| auto | 103.108.229.219 | Melbourne | — |

## Cách hoạt động

Extension chỉ là lớp mỏng trên API này. Toàn bộ luồng (`urban_client.py`):

```
B1  POST {api-pro}/registrations/clientApps/URBAN_VPN_BROWSER_EXTENSION/users/anonymous
    body {"clientApp":{"name","browser"}}
    -> {"type":"anonm","value":"<authToken>","owner":{"type":"ANONYMOUS"},"expired":false}
       đăng ký ẩn danh, không cần tài khoản; token chỉ có cờ `expired`, không có expirationTime

B2  POST {api-pro}/security/tokens/accs
    header Authorization: Bearer <authToken>
    -> {"type":"accs","value":"<JWT>","expirationTime":<ms>,"locations":[{"countryCode":..}],..}

B3  GET  {stats}/entrypoints/autoserver | countries | streamingservers
    header Authorization: Bearer <securityToken>, X-Client-App: <clientApp>, Accept: application/json
    server = {"name":"p-au22","address":{"primary":{"host":"..","port":8081}},
              "signature":"<base64>","country":{"code":{"iso2":"AU"}}, ...}

B4  POST {api-pro}/security/tokens/accs-proxy
    header Authorization: Bearer <securityToken>     <-- bắt buộc (interceptor của extension tự thêm)
    body {"type":"accs-proxy","clientApp":{"name"},"signature":"<B3.signature>"}
    -> {"value":"<proxyToken>"}

Dùng proxy:
    host:port           = B3.address.primary.host / .port       (thường :8081, scheme http)
    Proxy-Authorization = Basic base64("<proxyToken>:1")        <-- password LUÔN là "1"
```

Ghi chú triển khai:
- Token proxy được làm mới chủ động ở ngưỡng 300 giây ngay trên server đang gắn (giữ nguyên IP ra khi `--rotate 0`), không chặn luồng đang chạy.
- Tái sử dụng kết nối HTTPS keep-alive + nén `gzip` tới API và pre-warm pool TCP socket tới proxy upstream để giảm độ trễ bắt tay mỗi request.
- Upstream lỗi kết nối hoặc trả `407`/`403` → tự động cooldown server đó và chuyển sang server khác (có gộp đồng thời để tránh thundering herd).
- Cổng nằm trong `address.primary.port` (không phải `portRange`), chọn server theo `weight`.
- Không đọc/chạy bất kỳ code thu thập dữ liệu nào của extension.

## File

| File | Việc |
|---|---|
| `urban_client.py` | Protocol API (đăng ký ẩn danh → token → server → token proxy) + CLI |
| `urban_proxy.py` | Proxy HTTP/CONNECT cục bộ, tự quản lý token, warm pool và đổi server |
| `test_urban.py` | Unit & protocol integration tests (stdlib `unittest`) |
| `.urban_session.json` | Cache token (tự sinh khi chạy, không cần commit, xóa được bất cứ lúc nào) |

## Cảnh báo

- Đây là **HTTP proxy**, không phải VPN thật: không có tunnel/TUN, không mã hoá riêng.
  HTTPS vẫn được bảo vệ bởi TLS end-to-end (qua CONNECT), HTTP thường thì không.
- Dùng hạ tầng của họ ngoài extension gần như chắc chắn **trái ToS** của Urban VPN.
  Chỉ dùng cho học tập/nghiên cứu.
- Client đăng ký một user ẩn danh trên server họ mỗi khi token hết hạn; đừng spam đăng ký liên tục.

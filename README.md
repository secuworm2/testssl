# testssl.py

[testssl.sh](https://testssl.sh/)의 주요 기능을 **순수 Python**으로 옮긴 TLS/SSL 서버 점검 도구입니다.
bash, WSL, Cygwin, OpenSSL 바이너리 없이 Windows에 설치된 Python만으로 실행됩니다.

- Python 3.8 이상 (3.13 이상 권장). **외부 패키지가 필요 없습니다.**
- testssl.sh의 "sockets" 모드처럼 ClientHello를 직접 만들어 보냅니다. 그래서 로컬 OpenSSL이
  지원하지 않는 SSLv2/SSLv3, EXPORT/NULL/RC4 같은 오래된 cipher도 검사할 수 있습니다.
- 인증서 신뢰 체인은 **Windows 인증서 저장소**를 기준으로 검증합니다.

## 실행

```powershell
python testssl.py example.com
python testssl.py https://example.com:8443/login
python testssl.py -p -s -U example.com        # 프로토콜, cipher 분류, 취약점만
python testssl.py -t smtp smtp.example.com:587
python testssl.py --jsonfile r.json --htmlfile r.html --csvfile r.csv example.com
python testssl.py --file targets.txt          # 여러 대상(한 줄에 하나씩)
```

옵션을 주지 않으면 testssl.sh처럼 `-p -s -f -S -P -h -U`와 rating까지 모두 실행합니다.

## 옵션 (testssl.sh와 동일한 이름)

| 옵션 | 내용 |
|---|---|
| `-p, --protocols` | SSLv2, SSLv3, TLS 1.0–1.3 지원 여부 |
| `-s, --std` | cipher 분류별 점검 (NULL, aNULL, EXPORT, LOW, 3DES, CBC, AEAD) |
| `-f, --fs` | Forward Secrecy, 지원 곡선/그룹(ML-KEM 포함), DH 그룹, TLS 1.2 sig_algs |
| `-S, --server-defaults` | TLS 확장, 세션 티켓/재개, ALPN/NPN, 인증서 상세 정보(RSA/ECDSA 다중 인증서, OCSP stapling, CT, 체인) |
| `-P, --server-preference` | 프로토콜별 cipher 목록과 서버 우선순위 |
| `-E, --cipher-per-proto` | 프로토콜별 cipher 목록 (강도순) |
| `-c, --client-simulation` | 클라이언트 시뮬레이션 (브라우저/OS별 협상 결과) |
| `-9, --full` | 전체 검사 + `-E` (프로토콜별 허용 cipher 목록 포함) |
| `-e, --each-cipher` | 지원하는 전체 cipher 목록 |
| `-h, --header` | HSTS, HPKP, 서버/애플리케이션 배너, 쿠키, 보안 헤더, 리버스 프록시 |
| `-U, --vulnerable` | 아래 취약점 검사 전체 |
| `-H` / `-I` / `-BB` / `-R` / `-C` / `-B` | Heartbleed / CCS injection / ROBOT / 재협상 / CRIME / BREACH |
| `-O` / `-Z` / `-W` / `-F` / `-D` | POODLE / TLS_FALLBACK_SCSV / SWEET32 / FREAK / DROWN |
| `-J` / `-A` / `-L` / `-4` | LOGJAM / BEAST / LUCKY13 / RC4 |
| `--rating` | SSL Labs 가이드 기반 등급 |
| `-t, --starttls` | smtp, lmtp, pop3, imap, ftp, xmpp, xmpp-server, nntp, postgres, ldap |
| `--sni`, `--ip`, `-6`, `--all-ips` | 연결 대상 지정 |
| `--connect-timeout`, `--openssl-timeout` | 타임아웃(초) |
| `--jsonfile`, `--csvfile`, `--htmlfile`, `--logfile` | 결과 파일 저장 |
| `--color 0`, `--quiet`, `--debug 2` | 출력 제어 |

## 구성

```
testssl.py            진입점
testsslpy/
  ciphers.py          cipher suite DB (TLS 350개, SSLv2 8개) 및 속성 계산
  tlsraw.py           ClientHello 생성, ServerHello/Certificate/SKE 파싱, SSLv2
  net.py              TCP 연결, STARTTLS 협상, ssl 모듈 컨텍스트
  x509.py             의존성 없는 X.509 DER 파서
  scanner.py          프로토콜/cipher/FS/서버 기본값/인증서/HTTP 헤더
  vulns.py            취약점 검사
  renego.py           클라이언트 측 재협상 검사 (libssl ctypes)
  clientsim.py        클라이언트 시뮬레이션
  clientsim_data.py   클라이언트 ClientHello 데이터 (testssl.sh에서 변환)
  rating.py           등급 산정
  output.py           색상 콘솔, JSON/CSV/HTML/로그 출력
```

## testssl.sh와의 차이 및 제한 사항

- Ticketbleed, Winshock, Opossum, GREASE 검사, DNS CAA 조회는 구현하지 않았습니다.
- **Client simulation**은 testssl.sh 3.2의 클라이언트 데이터(`etc/client-simulation.txt`) 중
  기본 표시 대상(current) 35개 클라이언트의 실제 ClientHello를 그대로 재전송합니다.
- **클라이언트 측 재협상**(Secure Client-Initiated Renegotiation)은 Python에 포함된 OpenSSL
  라이브러리(libssl)를 ctypes로 직접 호출해 검사합니다(testssl.sh의 `s_client` + `R`과 같은 방식).
- 일부 항목(세션 재개, ALPN, HTTP 헤더, 신뢰 체인 검증)은 Python `ssl`(로컬 OpenSSL)을 사용합니다.
  서버가 RC4만 지원하는 경우처럼 로컬 OpenSSL로 연결할 수 없으면 이 항목들은 건너뜁니다.
  소켓 기반 검사(프로토콜, cipher, 취약점)는 이 영향을 받지 않습니다.
- 인증서 폐기 여부를 확인하러 CRL/OCSP 서버에 직접 접속하지는 않습니다.
  OCSP stapling 응답이 오면 그 상태(good/revoked)는 해석해서 보여 줍니다.
- 등급은 SSL Labs 가이드를 단순화한 참고용 결과입니다.

## 라이선스

testssl.sh는 GPLv2입니다. 이 포팅본도 GPLv2로 배포하는 것을 전제로 합니다.
허가받은 대상에만 사용하세요.

## 배포 / 빌드

| 방법 | 받는 쪽 요구사항 | 실행 |
|------|------------------|------|
| `dist/testssl.exe` | 기본 실행은 EXE 하나로 가능. TLS 1.2 3DES 핸드셰이크 검증에는 해당 암호군을 지원하는 Java 런타임 필요 | `testssl.exe --full example.com` |
| 소스 (`testssl.py` + `testsslpy/`) | Python 3.8+ | `python testssl.py --full example.com` |

### Windows에서 3DES 검증용 Java 설정

`dist\testssl.exe`는 `TESTSSL_JAVA`에 지정한 `java.exe`를 우선 사용합니다. 이 변수를 설정하지 않으면 `%JAVA_HOME%\bin\java.exe`, `PATH`의 `java.exe`, 실행 파일 폴더 아래의 `BurpSuite\jre\bin\java.exe` 순서로 찾습니다.

`dist` 폴더에서 **명령 프롬프트(CMD)** 를 열고 다음과 같이 실행합니다. 첫 줄은 설치 경로의 예시입니다. 사용하는 Java의 실제 경로를 입력하고, 마지막 줄의 주소를 검사 대상 주소로 바꾸세요.

```cmd
set "TESTSSL_JAVA=C:\tools\BurpSuite\jre\bin\java.exe"
"%TESTSSL_JAVA%" -version
testssl.exe -E https://example.com
```

두 번째 줄에 Java 버전이 표시되면 같은 창에서 검사를 실행할 수 있습니다. `set`은 현재 CMD 창에만 적용됩니다. 이후에도 같은 경로를 사용하려면 Windows 사용자 환경 변수에 `TESTSSL_JAVA`를 등록하고 새 CMD 창을 여세요.

### 암호군 검증 상태 코드

`-E`의 TLS 1.2·1.3 암호군 행 끝에 있는 대괄호는 전체 핸드셰이크 검증 결과입니다. 예를 들어 `ECDHE-RSA-DES-CBC3-SHA [NO CLIENT]`는 상대가 `ServerHello`에서 그 3DES 암호군을 선택했지만 검사 PC에서는 연결을 끝까지 검증할 수 없었다는 뜻입니다. 이 경우 먼저 위의 Java 경로와 해당 런타임의 3DES 지원 여부를 확인하세요.

| 표시 | 의미 |
|---|---|
| `TLS OK` | 해당 암호군으로 핸드셰이크를 완료했고 검사 클라이언트가 인증서 신뢰 체인과 접속 이름을 검증했습니다. |
| `TLS OK*` | 인증서 검증에 실패한 뒤 검증을 생략하고 다시 연결해 핸드셰이크를 완료했습니다. 해당 경로에서 암호군 사용은 확인됐고 상대의 신원은 미확인입니다. |
| `NO CLIENT` | 검사 PC의 TLS 라이브러리 또는 Java 검증기가 해당 암호군이나 요청한 서명 조건으로 검사할 수 없습니다. |
| `PEER CLOSED` | 핸드셰이크가 끝나기 전에 연결이 닫히거나 재설정됐습니다. 이 시도만으로 서버의 암호군 비활성화 여부를 판단할 수 없습니다. |
| `TLS ALERT` | TLS 구현이 `handshake_failure` 등의 경보를 기록했고 핸드셰이크가 완료되지 않았습니다. |
| `CERT ERROR` | 인증서 관련 오류가 발생했고 해당 암호군으로 핸드셰이크를 완료했다는 확인을 얻지 못했습니다. |
| `CONNECT ERROR` | TLS 협상을 시작하는 데 필요한 연결을 열거나 준비하는 중 오류가 발생했습니다. |
| `TIMEOUT` | 연결, 응답 또는 검증기 실행이 제한 시간 안에 끝나지 않았습니다. |
| `MISMATCH` | 협상 결과의 TLS 버전이나 암호군을 검사 조건과 일치하는 값으로 확인할 수 없습니다. |
| `CHECK FAILED` | 그 밖의 오류로 검증을 마치지 못했습니다. JSON의 `backend`와 `detail`에서 검증기와 오류 내용을 확인하세요. |

`--scan-ciphers`와 `--compare-ciphers`의 `Default`, `RSA only`, `ECDSA only` 열은 각각 기본 서명 목록, RSA 서명만 제시한 경우, ECDSA 서명만 제시한 경우의 결과입니다. 프로필 열의 `-`는 해당 암호군에 그 조건을 적용하지 않았다는 뜻입니다. 여러 암호군을 함께 제시한 경우에는 실제로 협상된 암호군에만 성공을 기록합니다.

`HTTP` 열은 그 행에서 선택된 연결로 `HEAD /`를 요청한 결과입니다. `200`과 `403` 모두 TLS 연결 후 HTTP 응답을 받았다는 뜻입니다. `TLS OK*`와 `200`이 함께 표시돼도 상대의 신원은 미확인입니다. `NO_RESPONSE`는 요청을 시도했으나 유효한 HTTP 상태 줄을 읽지 못한 경우이고, HTTP 열의 `-`는 HTTP 확인을 수행하지 않은 경우입니다.

다음과 같이 저장하면 JSON의 `profiles`에서 조건별 협상 번호(`negotiated_id`), HTTP 결과(`http`), 오류 내용(`detail`)을 확인할 수 있습니다.

```cmd
testssl.exe --scan-ciphers --jsonfile result.json https://example.com
```

### 기본 Python 스캐너 빌드

아래 명령은 `testssl.py`를 패키징합니다. 위의 Java 검증기가 포함된 배포본은 `testssl-accuracy/build.py`로 빌드합니다.

```cmd
pip install pyinstaller
pyinstaller --onefile --name testssl testssl.py
```

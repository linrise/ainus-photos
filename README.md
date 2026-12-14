# AINUS Photos — 사진

**Vercel 동적 서버** 위에서 도는 **암호화 사진 보관함**입니다.
사진은 암호문으로만 GitHub 저장소에 남고, 앱은 서버가 대신 커밋합니다.
사이트: <https://gallery.ainus.dev/>

폰·PC 어디서든 **패스코드만 입력하면** 바로 업로드·삭제·즐겨찾기가 됩니다
(GitHub 토큰을 브라우저에 넣을 필요가 없습니다).

## 구조

| 경로 | 내용 |
| --- | --- |
| `index.html` | 앱 전체 (잠금화면 · 격자 · 뷰어 · 업로드). Apple 사진 앱 스타일 UI, 한국어/러시아어/영어 |
| `api/` | Vercel 서버리스 함수 (Python) — 패스코드 검증 후 서버가 암호화·커밋 |
| `crypto.json` | PBKDF2 salt·반복 횟수와 **키 확인값**(SHA-256). 공개되어도 안전한 값만 있음 |
| `key.enc` | 마스터 키(32바이트)를 패스코드에서 파생한 키로 감싼 것 |
| `manifest.enc` | 사진 목록(프롬프트·모델·해상도·날짜·즐겨찾기) |
| `photos/<id>.enc`, `thumbs/<id>.enc` | 원본과 썸네일 (400×400) |
| `upload.py` | 사진을 암호화해 올리는 CLI (외부 PC·터미널용) |

## 암호 방식

```
bytes = "AINUSENC1" + iv(12) + ciphertext + tag(16)      AES-256-GCM
AAD   = "mk" | "manifest" | "photo:<id>" | "thumb:<id>"

KEK(K) = PBKDF2-HMAC-SHA256(패스코드, salt, 600,000)      crypto.json
check  = SHA-256(KEK)                                     패스코드 검증용
key.enc = AESGCM(KEK, 마스터키)
사진·목록 = AESGCM(마스터키, ...)
```

패스코드는 이 저장소 어디에도 적혀 있지 않습니다. 패스코드를 바꿔도 사진을 다시 암호화하지 않습니다
(`upload.py --set-password`가 마스터 키를 새 KEK로 다시 감쌉니다. 서버 환경변수 `GALLERY_PASSCODE`도 함께 바꿔야 합니다).

## 서버 API

모든 요청에 패스코드가 필요합니다: `X-Gallery-Passcode` 헤더(또는 `?passcode=`).

| 엔드포인트 | 하는 일 |
| --- | --- |
| `GET /api/auth` ✗ · `POST /api/auth` | `{"passcode":"…"}` → 패스코드 확인 |
| `GET /api/manifest` | 암호화된 목록(manifest.enc) 그대로 |
| `GET /api/blob?id=<id>&k=full\|thumb` | 암호화된 사진·썸네일 바이트 |
| `POST /api/upload` | 사진 1장 업로드 (아래 참고) |
| `POST /api/delete` | `{"id":"…"}` |
| `POST /api/favorite` | `{"id":"…","fav":true}` |

### curl 로 바로 올리기 (맥북·동생 PC)

```bash
# 원본 바이트 그대로 (가장 간단)
curl -X POST "https://gallery.ainus.dev/api/upload?name=IMG_0421.jpg&model=FLUX.1&prompt=새벽%20안개" \
     -H "X-Gallery-Passcode: ******" \
     -H "Content-Type: image/jpeg" \
     --data-binary @IMG_0421.jpg

# JSON + base64
curl -X POST https://gallery.ainus.dev/api/upload \
     -H "X-Gallery-Passcode: ******" -H "Content-Type: application/json" \
     -d "{\"name\":\"out.png\",\"model\":\"SDXL\",\"data\":\"$(base64 -i out.png)\"}"

# 목록·삭제·즐겨찾기
curl -H "X-Gallery-Passcode: ******" https://gallery.ainus.dev/api/manifest
curl -X POST https://gallery.ainus.dev/api/delete -H "X-Gallery-Passcode: ******" \
     -H "Content-Type: application/json" -d '{"id":"20261214-154000-c13e23"}'
```

- 서버가 **썸네일 생성 + AES-256-GCM 암호화 + 저장소 커밋 + manifest 갱신**을 한 번에 합니다.
- 아이폰 **HEIC/HEIF**도 서버가 읽어서 JPEG로 바꿔 넣습니다 (`pillow-heif`).
- 같은 사진(SHA-256 동일)은 두 번 올라가지 않습니다 (`"dup": true`).
- 한 요청의 본문 한도는 Vercel 기준 **≈4.5MB**입니다. 웹 앱은 3.2MB가 넘는 사진을 브라우저에서 한 번 줄여서 올리고, 서버도 6MB가 넘으면 거절합니다.

## 서버 환경변수 (Vercel)

| 이름 | 값 |
| --- | --- |
| `GALLERY_PASSCODE` | 보관함 패스코드 (마스터 키를 푸는 값) |
| `GH_TOKEN` | `linrise/ainus-photos` **Contents: Read and write** 권한 GitHub 토큰 |
| `GALLERY_REPO` | (선택) 기본 `linrise/ainus-photos` |

## CLI 로 올리기

```bash
pip3 install cryptography Pillow pillow-heif     # 한 번만

export AINUS_PHOTOS_PASSWORD='********'          # 또는 --password 로 매번 지정

python3 upload.py --file ~/Pictures/IMG_0421.jpg --model "FLUX.1 [dev]" --prompt "새벽 안개 낀 능선"
python3 upload.py --dir ~/Pictures/out --model "SDXL 1.0"
python3 upload.py --list
python3 upload.py --delete 20261214-071200-1eaa56
python3 upload.py --set-password --new-password 'new-long-passphrase'
```

- GitHub 인증은 `$GH_TOKEN`(저장소 쓰기 권한) 또는 이미 로그인된 `gh` CLI를 씁니다.

## 만든 것

- 라이트박스: [PhotoSwipe 5](https://photoswipe.com) (MIT) — 핀치 줌·더블탭·스와이프
- UI: Apple 사진 앱 스타일 직접 구현 (날짜별 격자, 즐겨찾기, 연/월 보기, 정보 시트, 미니 썸네일 스트립)
- 다국어: `ko`(기본) · `ru` · `en` — 헤더의 언어 버튼 또는 **⋯ → 언어**

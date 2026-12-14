# AINUS Photos — 사진

공개 GitHub Pages 위에서 도는 **암호화 사진 보관함**입니다. 서버가 없고, 저장소에는 암호문만 올라갑니다.
사이트: <https://gallery.ainus.dev/> · 예비 주소: <https://linrise.github.io/ainus-photos/>

## 무엇이 들어 있나

| 경로 | 내용 |
| --- | --- |
| `index.html` | 앱 전체 (잠금화면 · 격자 · 뷰어 · 업로드). Apple 사진 앱 스타일 UI, 한국어/러시아어/영어 |
| `crypto.json` | PBKDF2 salt·반복 횟수와 **키 확인값**(SHA-256). 공개되어도 안전한 값만 있음 |
| `key.enc` | 마스터 키(32바이트)를 패스코드에서 파생한 키로 감싼 것 |
| `manifest.enc` | 사진 목록(프롬프트·모델·해상도·날짜) |
| `photos/<id>.enc`, `thumbs/<id>.enc` | 원본과 썸네일 (400×400) |
| `upload.py` | 사진을 암호화해 올리는 CLI |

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
(`--set-password`가 마스터 키를 새 KEK로 다시 감쌉니다).

> **보안 범위**: 패스코드가 6자리 숫자라면, 저장소를 받아 간 사람이 오프라인에서 대입해 볼 수 있습니다
> (600,000회 PBKDF2 기준 대략 수십 시간 규모). 즉 이 잠금은 "지나가는 사람을 막는 커튼"에 가깝습니다.
> 진짜 비밀이 담긴 사진이라면 `--set-password`로 긴 암호문을 쓰세요.

## 사진 올리기

```bash
pip3 install cryptography                     # 한 번만

export AINUS_PHOTOS_PASSWORD='********'       # 또는 --password 로 매번 지정
# 또는: mkdir -p ~/.ainus-photos && echo '********' > ~/.ainus-photos/passcode

# 한 장
python3 upload.py --file ~/Pictures/IMG_0421.jpg \
    --model "FLUX.1 [dev]" --prompt "새벽 안개 낀 능선"

# 폴더 통째로
python3 upload.py --dir ~/Pictures/out --model "SDXL 1.0"

# 확인 / 삭제 / 암호 변경
python3 upload.py --list
python3 upload.py --delete 20261214-071200-1eaa56
python3 upload.py --set-password --new-password 'new-long-passphrase'

# 처음부터 다시 (키 재발급 — 기존 사진은 복호화 불가)
python3 upload.py --init --password '...' --force
```

- GitHub 인증은 `$GH_TOKEN`(저장소 쓰기 권한) 또는 이미 로그인된 `gh` CLI를 씁니다.
- iPhone HEIC 사진은 `pip3 install pillow-heif`를 넣으면 그대로 올릴 수 있습니다(없으면 JPEG로 변환 후 업로드).
- 같은 사진(SHA-256 동일)은 두 번 올라가지 않습니다.
- 사진의 EXIF 촬영일이 있으면 그 날짜로, 없으면 파일 수정일로 정렬합니다.

## 브라우저에서 바로 올리기

앱 오른쪽 위 **⋯ → GitHub 토큰**에 이 저장소의 `Contents: Read and write` 권한 토큰을 넣으면,
브라우저에서도 암호화 업로드·삭제가 됩니다. 토큰은 그 브라우저의 `localStorage`에만 남습니다.

## 만든 것

- 라이트박스: [PhotoSwipe 5](https://photoswipe.com) (MIT) — 핀치 줌·더블탭·스와이프
- UI: Apple 사진 앱 스타일 직접 구현 (날짜별 격자, 즐겨찾기, 연/월 보기, 정보 시트, 미니 썸네일 스트립)
- 다국어: `ko`(기본) · `ru` · `en` — 헤더의 언어 버튼 또는 **⋯ → 언어**

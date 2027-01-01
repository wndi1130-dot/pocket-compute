<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/brand/hero-dark.svg">
  <img src=".github/brand/hero-light.svg" alt="pocket-compute. 노트북이 못 받는 일을 남는 폰이 받아 줌. 작업 칸이 꽉 찬 노트북이 열린 서랍 속 폰에 작업 조각 하나를 넘기고, 폰에서는 지금 돌고 있는 조각 하나가 빛남." width="100%">
</picture>

# pocket-compute

[![CI](https://github.com/wndi1130-dot/pocket-compute/actions/workflows/ci.yml/badge.svg)](https://github.com/wndi1130-dot/pocket-compute/actions/workflows/ci.yml)

[English](README.md) · 한국어

[안드로이드 준비](docs/android-setup.md) · [사용법](docs/usage.md) · [설계](docs/design.md) · [측정값](docs/benchmarks.md) · [통신 규약](protocol/OCPK1.md) · [보안](SECURITY.md)

서랍에 굴러다니는 옛 안드로이드 폰도 ARM64 프로세서는 빠르고 메모리도 넉넉함. 그런데 SSH 스크립트로 일을 시키면 금방 망가짐. 안드로이드가 바쁜 백그라운드 프로세스를 죽이고, 셸을 느린 코어에만 묶어 두기 때문임. 그래서 폰의 Termux 안에서 루팅 없이 도는 작은 데몬과 Windows·Linux PC에서 쓰는 CLI를 만들었음. 주 컴퓨터의 메모리나 작업 칸이 차면 `pcompute run --node auto`가 작업 폴더를 받아 줄 수 있는 다음 기기로 복사하고, 거기서 돌린 뒤 결과를 가져옴.

## 한눈에

| | |
|---|---|
| 어디서 뭐가 도나 | 일하는 기기마다 `pcompute daemon`(안드로이드는 Termux, 아니면 Windows·Linux), PC에는 `pcompute` CLI |
| 연결 | 먼저 USB로 `adb forward`, 케이블을 뽑으면 SSH 터널(예: Tailscale 위) |
| 넘기기 | `--node auto`는 작업을 제출하기 전이나, 기기가 시작 전에 거절했을 때만 다음 기기로 넘김. 제출한 뒤 연결이 끊기면 같은 일을 두 번 돌리지 않으려고 `F-UNKNOWN`으로 멈춤 |
| 맞추기 | 셸, `--require` 도구, `--arch`가 기기와 맞아야 보냄. PowerShell 작업이 폰으로 갈 일은 없음 |
| 폰 지키기 | 메모리, 디스크, 작업 칸, CPU나 배터리 온도가 정해 둔 선을 넘으면 새 작업을 안 받음 |
| Cargo 지름길 | `pcompute cargo test`는 지금 프로젝트를 기기로 보내서 거기서 돌림. 통과한 결과는 24시간 다시 씀 |
| 의존성 | 없음. `Cargo.toml`의 `[dependencies]`가 비어 있고, HTTP·JSON·SHA-256·LZ4는 크레이트 안에 직접 짰음 |
| 시험 | CI에서 Ubuntu 144개, Windows 145개 통과(양쪽 다 1개는 건너뜀). Termux 준비 스크립트 시험도 따로 있음 |

Galaxy Note 20 Ultra에서 잰 속도, 동기화, 발열 수치는 잰 환경과 함께 [docs/benchmarks.md](docs/benchmarks.md)에 있음.

## 시작하기

PC에는 Rust 툴체인이 있어야 하고, 폰에는 GitHub에서 받은 Termux와 Termux:Boot가 있어야 함. Tailscale은 USB 케이블 없이 돌릴 때만 있으면 됨.

1. 안드로이드가 오래 도는 작업을 죽이지 못하게 ADB 설정을 한 번 바꿔 둠. 목록은 [docs/android-setup.md](docs/android-setup.md#1-prepare-non-root-android-device-one-time-adb-hardening)에 있음.

2. 폰의 Termux에서 아래를 돌리면 툴체인, 8022 포트에 키로만 들어가는 `sshd`, Termux:Boot 시작 스크립트가 깔림.

   ```bash
   bash scripts/setup-termux.sh
   ```

3. 폰에서 `pcompute`를 빌드해서(`scripts/build-android.ps1`로 크로스 컴파일해도 됨) `$HOME/bin/pcompute`로 넣음.

   ```bash
   mkdir -p "$HOME/bin"
   cargo build --release
   install -m 755 target/release/pcompute "$HOME/bin/pcompute.new"
   mv -f "$HOME/bin/pcompute.new" "$HOME/bin/pcompute"
   ```

   `~/.termux/boot/start-pcompute.sh`를 돌리면 데몬이 `127.0.0.1:19421`에서 뜨고, 멈추면 다시 띄움.

4. PC에서 CLI를 빌드하고 `target/release`를 `PATH`에 넣음. 폰의 `$HOME/pocket-compute/pcompute.token`은 PC의 `~/.pocket-compute/android-arm64.token`으로, [`examples/nodes.example.json`](examples/nodes.example.json)은 `~/.pocket-compute/nodes.json`으로 복사한 뒤 SSH 호스트와 필요하면 `adb_serial`을 고침.

   ```bash
   cargo build --release
   pcompute nodes
   pcompute run --node auto --ws ml_batch --sync ./project \
     --require python --threads 4 \
     --cmd "python train.py" --pull out --to ./out
   ```

`sync`, `submit`, `wait`, `logs`, `pcompute cargo` 같은 다른 명령은 [docs/usage.md](docs/usage.md)에 정리했음.

## 돌아가는 방식

```mermaid
flowchart LR
    C["내 PC<br/>pcompute CLI"] -->|"우선순위 10: SSH 터널"| L["두 번째 노트북<br/>pcompute daemon"]
    C -->|"우선순위 20: USB adb forward,<br/>또는 Tailscale 위 SSH"| P["안드로이드 폰<br/>Termux + pcompute daemon"]
    L -.->|"메모리나 칸이 차면 넘김"| P
```

`nodes.json`의 기기마다 우선순위가 있음. CLI는 기기 상태(남은 메모리, 디스크, 온도, 빈 칸, OS와 도구)를 먼저 보고, 바뀐 파일만 보낸 다음 작업을 한 번만 제출하고 결과 폴더를 받아 옴. 폰에서는 작업마다 세션과 프로세스 그룹을 따로 만들어서, 작업이 끝나거나 시간을 넘기면 남은 프로세스를 데몬이 전부 끔. 다 껐는지 확인하지 못하면 그 기기는 스스로 격리 상태가 되고 새 작업을 안 받음.

## 못 하는 것

- 내가 믿는 내 작업을 돌리려고 만들었음. 루팅 안 한 폰에서는 데몬과 작업이 같은 Termux 사용자로 돌아서 작업이 토큰을 읽을 수 있음. 남이 만든 믿을 수 없는 코드는 Termux 기기에서 돌리면 안 됨. 자세한 건 [SECURITY.md](SECURITY.md)에 있음.
- 데몬은 `127.0.0.1`에서만 들음. USB `adb forward`나 키로만 들어가는 SSH 터널로 붙어야 하고, `sshd`를 공용 네트워크에 열어 두면 안 됨.
- 루팅 없이는 cgroup을 못 써서, 환경 변수를 지우고 두 번 fork한 뒤 새 세션을 여는 악성 프로세스는 추적을 빠져나갈 수 있음.
- 프로젝트 폴더 밖의 경로 의존성은 `pcompute cargo`가 안 보냄. 그럴 땐 `pcompute run --sync <dir>`을 씀.
- 인증 정보처럼 보이는 파일(`.env`, `*.pem`, `*.key`, `id_rsa*`, `.ssh/`)은 절대 올리지 않음.
- CI는 Ubuntu와 Windows에서 돎. 안드로이드 수치는 폰 한 대(Galaxy Note 20 Ultra)에서 잰 것임.

## 더 보기

- [docs/android-setup.md](docs/android-setup.md): ADB 설정, Termux 준비, 빌드, 데몬 옵션
- [docs/usage.md](docs/usage.md): 평소 쓰는 명령, `pcompute cargo`가 결과를 다시 쓰는 방식
- [docs/design.md](docs/design.md): 그냥 SSH로는 안드로이드에서 왜 망가지는지, 데몬이 지키는 약속
- [docs/benchmarks.md](docs/benchmarks.md): 확인 단계, 동기화 속도, 3분 발열 시험
- [protocol/OCPK1.md](protocol/OCPK1.md): HTTP 엔드포인트와 `OCPK1` LZ4 동기화 형식
- [SECURITY.md](SECURITY.md): 위협 모델

## 라이선스

MIT. [LICENSE](LICENSE) 참고.

<sub>[귀제비](https://wndi1130-dot.github.io/)가 만들었음</sub>

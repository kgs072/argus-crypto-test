#!/usr/bin/env bash
# Argus RedTeam — Go PQC 라이브러리 설치 스크립트

echo "=== pqc-unified Go 모듈 설치 ==="

# 방법 1: Go 모듈 레지스트리에서 다운로드 (공개 패키지)
if go get github.com/blocksec/pqc-unified@latest 2>/dev/null; then
    echo "[방법 1 성공] go get으로 모듈 다운로드 완료"
    go mod tidy
    echo "완료. go build ./... 로 빌드하세요."
    exit 0
fi

# 방법 2: 소스에서 직접 빌드 (레지스트리 미게재 또는 private 모듈)
echo "[방법 1 실패] 소스에서 직접 설치를 시도합니다..."

if ! command -v git &>/dev/null; then
    echo "오류: git이 설치되어 있지 않습니다."
    exit 1
fi

INSTALL_DIR="/tmp/pqc-unified-go"
git clone https://github.com/blocksec/pqc-unified "$INSTALL_DIR" 2>/dev/null || {
    echo "오류: 저장소 클론에 실패했습니다."
    echo "수동 설치: https://github.com/blocksec/pqc-unified 에서 Go 바인딩을 확인하세요."
    exit 1
}

# go.mod의 require를 로컬 경로로 교체 (replace 디렉티브 사용)
echo "" >> go.mod
echo "replace github.com/blocksec/pqc-unified => $INSTALL_DIR/go" >> go.mod

go mod tidy
echo "완료 (로컬 replace 사용). go build ./... 로 빌드하세요."
echo "참고: 배포 전 replace 디렉티브를 실제 버전으로 교체하세요."

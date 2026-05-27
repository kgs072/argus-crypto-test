#!/usr/bin/env bash
# Argus RedTeam — Go PQC 라이브러리 설치 스크립트
set -e

echo "go mod tidy 실행 (pqc-unified 모듈 다운로드 및 go.sum 갱신)..."
go mod tidy

echo "완료. go build ./... 로 빌드하세요."
